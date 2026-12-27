from __future__ import annotations

import json
import os
import re
import time
from collections import defaultdict
from typing import Any

from .ignore import DEFAULT_MAX_FILE_BYTES, collect_files
from .pre_scan import local_candidates, run_external_scanners
from .prompts import MODEL1_SYSTEM_PROMPT, MODEL2_SYSTEM_PROMPT, make_model1_prompt, make_model2_prompt
from .providers import ProviderError, call_model, provider_key
from .schemas import load_schema, validate_candidate_payload, validate_decision_payload
from .types import Candidate, Decision, ScanReport


class Budget:
    def __init__(
        self,
        max_calls: int | None = None,
        max_tokens: int | None = None,
    ) -> None:
        self.max_calls = max(
            0,
            int(os.environ.get("AI_SECURITY_MAX_MODEL2_CALLS", "20"))
            if max_calls is None else max_calls,
        )
        self.max_tokens = max(
            0,
            int(os.environ.get("AI_SECURITY_MAX_MODEL2_TOKENS", "50000"))
            if max_tokens is None else max_tokens,
        )
        self.calls = 0
        self.tokens = 0

    def reserve(self, token_estimate: int) -> bool:
        if self.calls >= self.max_calls or self.tokens + token_estimate > self.max_tokens:
            return False
        self.calls += 1
        self.tokens += token_estimate
        return True


def _parse_json(text: str) -> Any:
    cleaned = text.strip()
    fence = re.fullmatch(r"```(?:json)?\s*([\s\S]*?)```", cleaned, re.I)
    if fence:
        cleaned = fence.group(1).strip()
    return json.loads(cleaned)


def _line_range(value: str) -> tuple[int, int]:
    match = re.fullmatch(r"\s*([1-9]\d*)(?:\s*-\s*([1-9]\d*))?\s*", value)
    if not match:
        raise ValueError("satir_araligi must be a positive line or line range")
    start = int(match.group(1))
    end = int(match.group(2) or start)
    if end < start or end - start > 100:
        raise ValueError("candidate line range is invalid or too wide")
    return start, end


def _normalize_evidence(value: str) -> str:
    return " ".join(value.split())


def verify_candidate(raw: dict[str, Any], relative_file: str, source: str) -> Candidate:
    allowed = {"dosya", "satir_araligi", "aday_acik", "kanit_kodu", "guven_notu", "rule_id"}
    if set(raw) - allowed:
        raise ValueError("candidate contains unexpected fields")
    if raw.get("dosya") != relative_file:
        raise ValueError(f"candidate path mismatch ({raw.get('dosya')!r})")
    file_value = str(raw["dosya"]).replace("\\", "/")
    if file_value.startswith("/") or re.match(r"^[A-Za-z]:", file_value) or ".." in file_value.split("/"):
        raise ValueError("candidate path is absolute or contains traversal")
    start, end = _line_range(str(raw["satir_araligi"]))
    lines = source.splitlines()
    if end > len(lines):
        raise ValueError(f"candidate line {end} exceeds source line count {len(lines)}")
    evidence = str(raw["kanit_kodu"])
    if not evidence.strip():
        raise ValueError("candidate evidence is empty")
    region = "\n".join(lines[start - 1:end])
    if _normalize_evidence(evidence) not in _normalize_evidence(region):
        raise ValueError("candidate evidence does not occur in the claimed line range")
    rule_id = str(raw.get("rule_id") or "ai.candidate")
    candidate_id = f"{relative_file}:{start}:{rule_id}"
    return Candidate(
        candidate_id=candidate_id,
        file=relative_file,
        start_line=start,
        end_line=end,
        aday_acik=str(raw["aday_acik"]).strip()[:1500],
        kanit_kodu=evidence[:4000],
        guven_notu=str(raw["guven_notu"]).strip()[:500],
        rule_id=rule_id[:200],
        source="model_1",
    )


class SecurityScanner:
    def __init__(
        self,
        model1_provider: str | None = None,
        model1: str | None = None,
        model2_provider: str | None = None,
        model2: str | None = None,
        offline: bool = False,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_candidates_per_file: int | None = None,
        max_model2_calls: int | None = None,
        max_model2_tokens: int | None = None,
        deep_analysis: bool = False,
    ) -> None:
        self.model1_provider = model1_provider or os.environ.get("AI_SECURITY_MODEL1_PROVIDER", os.environ.get("AI_SECURITY_PROVIDER", "anthropic"))
        self.model2_provider = model2_provider or os.environ.get("AI_SECURITY_MODEL2_PROVIDER", os.environ.get("AI_SECURITY_PROVIDER", self.model1_provider))
        self.model1 = model1 or os.environ.get("AI_SECURITY_MODEL1", "")
        self.model2 = model2 or os.environ.get("AI_SECURITY_MODEL2", "")
        self.offline = offline or not bool(self.model1)
        self.max_file_bytes = max_file_bytes
        self.max_candidates = (
            max(1, int(os.environ.get("MAX_CANDIDATES_PER_FILE", "10")))
            if max_candidates_per_file is None else max_candidates_per_file
        )
        if self.max_candidates <= 0:
            raise ValueError("max_candidates_per_file must be positive")
        self.deep_analysis = deep_analysis
        self.budget = Budget(max_model2_calls, max_model2_tokens)

    def scan(self, path: str) -> ScanReport:
        started = time.monotonic()
        root, file_paths, skipped = collect_files(path, max_file_bytes=self.max_file_bytes)
        report = ScanReport(root=root, skipped_files=skipped)
        candidates_by_file: dict[str, list[Candidate]] = defaultdict(list)
        model1_handoff_files: set[str] = set()
        sources: dict[str, str] = {}
        external_status: dict[str, list[str]] = defaultdict(list)
        m1_schema = load_schema("model1_candidates.schema.json")
        m2_schema = load_schema("model2_decisions.schema.json")

        model1_ready = (
            not self.offline
            and bool(self.model1)
            and bool(provider_key(self.model1_provider, 1))
        )
        if not self.offline and self.model1 and not provider_key(self.model1_provider, 1):
            report.errors.append("model_1 model ayarlı ancak API anahtarı ortam değişkeninde yok.")
        if self.offline:
            report.tool_status["model_1"] = "offline/not configured; deterministic local pre-scan only"

        for full_path in file_paths:
            relative = os.path.relpath(full_path, root).replace("\\", "/")
            try:
                raw = _read_text_file(full_path, self.max_file_bytes)
            except (OSError, UnicodeError, ValueError) as exc:
                report.skipped_files.append({"file": relative, "reason": str(exc)})
                continue
            sources[relative] = raw
            found = local_candidates(relative, raw)
            external, status = run_external_scanners(full_path, root)
            for name, result in status.items():
                external_status[name].append(result)
            found.extend(external)

            if model1_ready:
                warnings = [
                    f"line {candidate.start_line}: {candidate.rule_id} — {candidate.aday_acik}"
                    for candidate in found
                ]
                prompt = make_model1_prompt(
                    relative, raw, m1_schema, warnings,
                    deep_analysis=self.deep_analysis,
                )
                try:
                    response, input_tokens, output_tokens = call_model(
                        self.model1_provider, self.model1, MODEL1_SYSTEM_PROMPT,
                        prompt, m1_schema, 1,
                    )
                    report.stats["model1_input_tokens_estimate"] = report.stats.get("model1_input_tokens_estimate", 0) + input_tokens
                    report.stats["model1_output_tokens_estimate"] = report.stats.get("model1_output_tokens_estimate", 0) + output_tokens
                    raw_items = validate_candidate_payload(_parse_json(response))
                    for item in raw_items[:self.max_candidates]:
                        try:
                            verified = verify_candidate(item, relative, raw)
                            found.append(verified)
                            model1_handoff_files.add(relative)
                        except (KeyError, TypeError, ValueError) as exc:
                            report.rejected_candidates.append({
                                "file": relative,
                                "candidate": item,
                                "reason": str(exc),
                            })
                    if len(raw_items) > self.max_candidates:
                        report.rejected_candidates.append({
                            "file": relative,
                            "reason": f"MAX_CANDIDATES_PER_FILE={self.max_candidates} exceeded; excess model_1 candidates discarded.",
                            "discarded_count": len(raw_items) - self.max_candidates,
                        })
                except (ProviderError, json.JSONDecodeError, ValueError) as exc:
                    report.errors.append(f"model_1 {relative}: {exc}")

            unique: dict[tuple[int, int, str], Candidate] = {}
            for candidate in found:
                key = (candidate.start_line, candidate.end_line, candidate.rule_id)
                unique.setdefault(key, candidate)
            all_candidates = list(unique.values())
            ordered = all_candidates[:self.max_candidates]
            for candidate in all_candidates[self.max_candidates:]:
                report.rejected_candidates.append({
                    "file": relative,
                    "candidate_id": candidate.candidate_id,
                    "reason": f"MAX_CANDIDATES_PER_FILE={self.max_candidates} reached.",
                })
            candidates_by_file[relative] = ordered

        report.tool_status.update({
            name: ("ok" if all(value == "ok" for value in values) else "; ".join(sorted(set(values))))
            for name, values in external_status.items()
        })
        report.candidates = [
            candidate.to_dict()
            for file_name in sorted(candidates_by_file)
            for candidate in candidates_by_file[file_name]
        ]
        model2_provider_ready = (
            not self.offline
            and model1_ready
            and bool(self.model2)
            and bool(provider_key(self.model2_provider, 2))
        )
        if not self.offline and self.model2 and not provider_key(self.model2_provider, 2):
            report.errors.append("model_2 model ayarlı ancak API anahtarı ortam değişkeninde yok.")
        if self.model2 and not model1_ready:
            report.tool_status["model_2"] = "not called because model_1 is not ready"

        for file_name, candidates in candidates_by_file.items():
            if not candidates:
                continue
            if model1_ready and file_name not in model1_handoff_files:
                for candidate in candidates:
                    report.decisions.append(Decision(
                        candidate_id=candidate.candidate_id,
                        status="needs_review",
                        reason="model_1 boş/kanıtsız aday döndürdü; model_2 çağrılmadı.",
                    ).to_dict())
                continue
            if not model2_provider_ready:
                for candidate in candidates:
                    report.decisions.append(Decision(
                        candidate_id=candidate.candidate_id,
                        status="needs_review",
                        reason="Model 2 yapılandırılmadı; otomatik onay verilmedi.",
                    ).to_dict())
                continue
            candidate_payload = [
                {"candidate_id": item.candidate_id, **item.to_handoff()}
                for item in candidates
            ]
            local_warnings = [
                f"line {candidate.start_line}: {candidate.rule_id} — {candidate.aday_acik}"
                for candidate in candidates if candidate.source != "model_1"
            ]
            prompt = make_model2_prompt(
                candidate_payload, {file_name: sources[file_name]}, m2_schema, local_warnings,
                deep_analysis=self.deep_analysis,
            )
            estimate = (len(MODEL2_SYSTEM_PROMPT) + len(prompt)) // 4 + 4096
            if not self.budget.reserve(estimate):
                for candidate in candidates:
                    report.decisions.append(Decision(
                        candidate_id=candidate.candidate_id,
                        status="needs_review",
                        reason="Model 2 çağrı/token bütçesi kapısı nedeniyle inceleme atlandı.",
                    ).to_dict())
                continue
            report.stats["model2_candidates"] = report.stats.get("model2_candidates", 0) + len(candidates)
            try:
                response, input_tokens, output_tokens = call_model(
                    self.model2_provider, self.model2, MODEL2_SYSTEM_PROMPT,
                    prompt, m2_schema, 2,
                )
                report.stats["model2_input_tokens_estimate"] = report.stats.get("model2_input_tokens_estimate", 0) + input_tokens
                report.stats["model2_output_tokens_estimate"] = report.stats.get("model2_output_tokens_estimate", 0) + output_tokens
                decisions = validate_decision_payload(_parse_json(response))
                by_id = {candidate.candidate_id: candidate for candidate in candidates}
                seen: set[str] = set()
                for item in decisions:
                    candidate_id = str(item.get("candidate_id", ""))
                    candidate = by_id.get(candidate_id)
                    if candidate is None or candidate_id in seen:
                        report.rejected_candidates.append({
                            "file": file_name,
                            "candidate_id": candidate_id,
                            "reason": "unknown or duplicate model_2 candidate_id",
                        })
                        continue
                    seen.add(candidate_id)
                    decision = Decision(
                        candidate_id=candidate_id,
                        status=item["status"],
                        reason=str(item["reason"])[:2000],
                        title=str(item.get("title") or candidate.aday_acik)[:300],
                        severity=str(item.get("severity") or "medium"),
                        category=str(item.get("category") or candidate.rule_id)[:200],
                        description=str(item.get("description") or candidate.aday_acik)[:4000],
                        recommendation=str(item.get("recommendation") or "")[:4000],
                        patch=str(item.get("patch") or "")[:30000],
                    )
                    report.decisions.append(decision.to_dict())
                    if decision.status == "confirmed":
                        report.findings.append({
                            "rule_id": candidate.rule_id,
                            "candidate_id": candidate.candidate_id,
                            "file": candidate.file,
                            "start_line": candidate.start_line,
                            "end_line": candidate.end_line,
                            "title": decision.title,
                            "severity": decision.severity,
                            "category": decision.category,
                            "description": decision.description,
                            "recommendation": decision.recommendation,
                        })
                for candidate in candidates:
                    if candidate.candidate_id not in seen:
                        report.decisions.append(Decision(
                            candidate_id=candidate.candidate_id,
                            status="needs_review",
                            reason="model_2 yanıtında bu aday için karar bulunamadı.",
                        ).to_dict())
            except (ProviderError, json.JSONDecodeError, ValueError) as exc:
                report.errors.append(f"model_2 {file_name}: {exc}")
                for candidate in candidates:
                    report.decisions.append(Decision(
                        candidate_id=candidate.candidate_id,
                        status="needs_review",
                        reason=f"model_2 sonucu doğrulanamadı: {exc}",
                    ).to_dict())

        report.stats.update({
            "files_scanned": len(sources),
            "candidates": len(report.candidates),
            "rejected_candidates": len(report.rejected_candidates),
            "model2_calls": self.budget.calls,
            "model2_tokens_estimate": self.budget.tokens,
            "model2_call_budget": self.budget.max_calls,
            "model2_token_budget_estimate": self.budget.max_tokens,
            "max_candidates_per_file": self.max_candidates,
            "analysis_profile": "deep" if self.deep_analysis else "standard",
            "elapsed_seconds": round(time.monotonic() - started, 4),
            "offline": self.offline,
        })
        return report


def _read_text_file(path: str, max_bytes: int) -> str:
    with open(path, "rb") as source:
        raw = source.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"dosya boyutu {max_bytes} baytı aşıyor")
    if b"\x00" in raw and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise ValueError("ikili dosya olarak reddedildi (NUL byte)")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("latin-1")
