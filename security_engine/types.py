from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Candidate:
    candidate_id: str
    file: str
    start_line: int
    end_line: int
    aday_acik: str
    kanit_kodu: str
    guven_notu: str
    rule_id: str = "ai.candidate"
    source: str = "model_1"

    def to_handoff(self) -> dict[str, Any]:
        return {
            "dosya": self.file,
            "satir_araligi": f"{self.start_line}-{self.end_line}",
            "aday_acik": self.aday_acik,
            "kanit_kodu": self.kanit_kodu,
            "guven_notu": self.guven_notu,
        }

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["satir_araligi"] = f"{self.start_line}-{self.end_line}"
        return result


@dataclass
class Decision:
    candidate_id: str
    status: str
    reason: str
    title: str = ""
    severity: str = "medium"
    category: str = "security"
    description: str = ""
    recommendation: str = ""
    patch: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    root: str
    findings: list[dict[str, Any]] = field(default_factory=list)
    candidates: list[dict[str, Any]] = field(default_factory=list)
    decisions: list[dict[str, Any]] = field(default_factory=list)
    rejected_candidates: list[dict[str, Any]] = field(default_factory=list)
    skipped_files: list[dict[str, str]] = field(default_factory=list)
    tool_status: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
