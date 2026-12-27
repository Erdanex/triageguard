from __future__ import annotations

import base64
import io
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from typing import Any


class GitHubError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def github_request(
    method: str,
    endpoint: str,
    payload: dict[str, Any] | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    access_token = token or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not access_token:
        raise GitHubError("GITHUB_TOKEN veya GH_TOKEN ortam değişkeninde bulunamadı.")
    url = "https://api.github.com" + endpoint
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "triageguard",
    }
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        opener = urllib.request.build_opener(_NoRedirect())
        with opener.open(request, timeout=30) as response:
            body = response.read()
        if not body:
            return {}
        parsed = json.loads(body.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:1000]
        exc.close()
        raise GitHubError(f"GitHub API HTTP {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise GitHubError(f"GitHub API isteği başarısız: {exc}") from exc


def upload_sarif(sarif: dict[str, Any], token: str | None = None) -> dict[str, Any]:
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    commit_sha = os.environ.get("GITHUB_SHA", "")
    ref = os.environ.get("GITHUB_REF", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise GitHubError("GITHUB_REPOSITORY owner/repo biçiminde ayarlı değil.")
    if not re.fullmatch(r"[0-9a-fA-F]{40,64}", commit_sha):
        raise GitHubError("GITHUB_SHA geçerli commit SHA değil.")
    if not ref.startswith("refs/"):
        raise GitHubError("GITHUB_REF geçerli ref değil.")

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("scan.sarif", json.dumps(sarif, ensure_ascii=False))
    payload = {
        "commit_sha": commit_sha,
        "ref": ref,
        "sarif": base64.b64encode(buffer.getvalue()).decode("ascii"),
        "tool_name": "TriageGuard",
    }
    endpoint = f"/repos/{repository}/code-scanning/sarifs"
    return github_request("POST", endpoint, payload, token=token)
