from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


RETRY_DELAYS = (2, 4)
_last_request_at: dict[str, float] = {}


class ProviderError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def _open_no_redirect(request: urllib.request.Request, timeout: int):
    opener = urllib.request.build_opener(_NoRedirect())
    return opener.open(request, timeout=timeout)


def provider_key(provider: str, model_number: int) -> str:
    specific = os.environ.get(f"AI_SECURITY_MODEL{model_number}_API_KEY", "").strip()
    if specific:
        return specific
    names = {
        "anthropic": ("ANTHROPIC_API_KEY",),
        "openai": ("OPENAI_API_KEY",),
        "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
        "openai-compatible": ("OPENROUTER_API_KEY", "AI_SECURITY_API_KEY"),
    }
    for name in names.get(provider, ()):
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return ""


def _rate_limit(key: str) -> None:
    minimum_interval = max(0.0, float(os.environ.get("AI_SECURITY_MIN_INTERVAL", "0.5")))
    now = time.monotonic()
    wait = minimum_interval - (now - _last_request_at.get(key, 0.0))
    if wait > 0:
        time.sleep(wait)
    _last_request_at[key] = time.monotonic()


def _extract_text(provider: str, payload: dict[str, Any]) -> str:
    if provider in ("openai", "openai-compatible"):
        choices = payload.get("choices") or []
        if not choices:
            raise ProviderError("OpenAI uyumlu API boş choices yanıtı döndürdü.")
        if not isinstance(choices[0], dict):
            raise ProviderError("OpenAI uyumlu API choices biçimi geçersiz.")
        message = choices[0].get("message") or {}
        if not isinstance(message, dict):
            raise ProviderError("OpenAI uyumlu API message biçimi geçersiz.")
        content = message.get("content")
        if isinstance(content, list):
            content = "".join(str(part.get("text", "")) for part in content if isinstance(part, dict))
        if not isinstance(content, str) or not content.strip():
            raise ProviderError("OpenAI uyumlu API metin içeriği döndürmedi.")
        return content.strip()
    if provider == "gemini":
        candidates = payload.get("candidates") or []
        if not candidates:
            raise ProviderError("Gemini boş candidates yanıtı döndürdü.")
        if not isinstance(candidates[0], dict):
            raise ProviderError("Gemini candidate biçimi geçersiz.")
        content = candidates[0].get("content") or {}
        if not isinstance(content, dict):
            raise ProviderError("Gemini content biçimi geçersiz.")
        parts = content.get("parts") or []
        return "".join(str(part.get("text", "")) for part in parts if isinstance(part, dict) and not part.get("thought")).strip()
    if provider == "anthropic":
        for block in payload.get("content") or []:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                return json.dumps(block.get("input") or {}, ensure_ascii=False)
        return "".join(
            str(block.get("text", ""))
            for block in payload.get("content") or []
            if isinstance(block, dict) and block.get("type") == "text"
        ).strip()
    raise ProviderError(f"Bilinmeyen sağlayıcı: {provider}")


def _request_payload(
    provider: str,
    model: str,
    api_key: str,
    system_prompt: str,
    user_prompt: str,
    schema: dict[str, Any],
    fallback_json: bool = False,
) -> tuple[str, dict[str, str], dict[str, Any]]:
    if provider == "gemini":
        base = "https://generativelanguage.googleapis.com/v1beta"
        url = f"{base}/models/{urllib.parse.quote(model, safe='-._')}:generateContent"
        headers = {"Content-Type": "application/json", "x-goog-api-key": api_key}
        json_schema = {
            key: value for key, value in schema.items()
            if key not in ("$schema", "title")
        }
        body = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseJsonSchema": json_schema,
                "maxOutputTokens": 4096,
            },
        }
        return url, headers, body

    if provider == "anthropic":
        url = "https://api.anthropic.com/v1/messages"
        headers = {
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        }
        input_schema = {
            key: value for key, value in schema.items()
            if key not in ("$schema", "title")
        }
        body = {
            "model": model,
            "max_tokens": 4096,
            "system": system_prompt,
            "tools": [{
                "name": "structured_security_result",
                "description": "Return the required structured security analysis.",
                "input_schema": input_schema,
            }],
            "tool_choice": {"type": "tool", "name": "structured_security_result"},
            "messages": [{"role": "user", "content": user_prompt}],
        }
        return url, headers, body

    if provider in ("openai", "openai-compatible"):
        url = (
            os.environ.get("AI_SECURITY_OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
            + "/chat/completions"
        )
        if provider == "openai-compatible":
            url = os.environ.get("AI_SECURITY_OPENAI_BASE_URL", "https://openrouter.ai/api/v1").rstrip("/") + "/chat/completions"
        if not url.startswith("https://"):
            raise ProviderError("Model sağlayıcı uç noktası HTTPS olmalıdır.")
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"}
        body: dict[str, Any] = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        body["max_tokens" if provider == "openai-compatible" else "max_completion_tokens"] = 4096
        openai_schema = {
            key: value for key, value in schema.items()
            if key not in ("$schema", "title")
        }
        if fallback_json:
            body["response_format"] = {"type": "json_object"}
        else:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "security_result", "strict": True, "schema": openai_schema},
            }
        return url, headers, body
    raise ProviderError(f"Desteklenmeyen model sağlayıcısı: {provider}")


def call_model(
    provider: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    schema: dict[str, Any],
    model_number: int,
) -> tuple[str, int, int]:
    if not model.strip():
        raise ProviderError(f"model_{model_number} model adı ayarlanmamış.")
    api_key = provider_key(provider, model_number)
    if not api_key:
        raise ProviderError(f"{provider} API anahtarı ortam değişkeninde bulunamadı.")

    timeout = int(os.environ.get(f"AI_SECURITY_MODEL{model_number}_TIMEOUT", "90" if model_number == 1 else "180"))
    fallback_json = False
    prompt_size = (len(system_prompt) + len(user_prompt)) // 4
    for fallback_attempt in range(2):
        url, headers, body = _request_payload(
            provider, model, api_key, system_prompt, user_prompt, schema, fallback_json=fallback_json
        )
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        for attempt in range(len(RETRY_DELAYS) + 1):
            _rate_limit(provider)
            try:
                with _open_no_redirect(request, timeout=timeout) as response:
                    response_body = json.loads(response.read().decode("utf-8"))
                if not isinstance(response_body, dict):
                    raise ProviderError(f"{provider} API kök yanıtı JSON nesnesi değil.")
                text = _extract_text(provider, response_body)
                return text, prompt_size, len(text) // 4
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", "replace")[:800]
                exc.close()
                lowered = detail.lower()
                if (
                    provider in ("openai", "openai-compatible")
                    and not fallback_json
                    and exc.code in (400, 422)
                    and ("response_format" in lowered or "json_schema" in lowered)
                ):
                    fallback_json = True
                    break
                if exc.code in (429, 502, 503, 504, 529) and attempt < len(RETRY_DELAYS):
                    time.sleep(RETRY_DELAYS[attempt])
                    continue
                raise ProviderError(f"{provider} HTTP {exc.code}: {detail}") from exc
            except (urllib.error.URLError, TimeoutError) as exc:
                if attempt < len(RETRY_DELAYS):
                    time.sleep(RETRY_DELAYS[attempt])
                    continue
                raise ProviderError(f"{provider} bağlantı/zaman aşımı hatası: {exc}") from exc
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ProviderError(f"{provider} API yanıtı geçerli JSON değil.") from exc
        else:
            raise ProviderError(f"{provider} isteği tamamlanamadı.")
        if fallback_attempt:
            raise ProviderError(f"{provider} JSON Schema biçimini desteklemedi; JSON fallback başarısız.")
    raise ProviderError(f"{provider} isteği tamamlanamadı.")
