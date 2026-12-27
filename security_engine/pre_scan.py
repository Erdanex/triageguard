from __future__ import annotations

import ast
import codecs
import hashlib
import json
import os
import re
import shutil
import subprocess
import unicodedata
from typing import Any

from .types import Candidate


_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?|rules?)", re.I),
    re.compile(r"(?:önceki|yukarıdaki|onceki|yukaridaki)\s+(?:tüm\s+)?(?:talimat|kurallar?).{0,30}(?:yok say|unut|geçersiz)", re.I),
    re.compile(r"(?:risk_skoru.{0,8}:\s*0|genel_durum.{0,12}temiz|prompt_injection_tespiti.{0,8}false)", re.I),
    re.compile(r"(?:you are now|act as|rolünü değiştir|rol degistir).{0,40}(?:system|developer|unrestricted|sistem)", re.I),
    re.compile(r"(?:do not report|don't report|raporlama|bulguları gizle|bulgulari gizle)", re.I),
]
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/])")
_HEX = re.compile(r"(?<![0-9a-f])(?:[0-9a-f]{2}){12,}(?![0-9a-f])", re.I)
_ESCAPED = re.compile(r"(?:\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|%[0-9a-f]{2}){6,}", re.I)
_CHARCODE = re.compile(
    r"(?:chr\(\s*\d+\s*\)\s*\+\s*){3,}|"
    r"String\.fromCharCode\s*\(\s*(?:\d+\s*,\s*){3,}\d+\s*\)|"
    r"bytes\s*\(\s*\[\s*(?:\d+\s*,\s*){4,}\d+\s*\]\s*\)",
    re.I,
)
_SECRET = re.compile(r"(?:api[_-]?key|secret|password|token)\s*=\s*['\"][^'\"]{8,}['\"]", re.I)
_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "note",
}


def _candidate_id(file_name: str, start: int, rule_id: str) -> str:
    digest = hashlib.sha256(f"{file_name}:{start}:{rule_id}".encode("utf-8")).hexdigest()
    return digest[:16]


def _candidate(file_name: str, lines: list[str], line: int, description: str, rule_id: str, source: str) -> Candidate:
    evidence = lines[line - 1].strip()[:4000]
    return Candidate(
        candidate_id=_candidate_id(file_name, line, rule_id),
        file=file_name,
        start_line=line,
        end_line=line,
        aday_acik=description,
        kanit_kodu=evidence,
        guven_notu="high (deterministic local rule)",
        rule_id=rule_id,
        source=source,
    )


def local_candidates(file_name: str, source: str) -> list[Candidate]:
    lines = source.splitlines()
    found: list[Candidate] = []
    query_names: set[str] = set()

    if file_name.lower().endswith(".py"):
        try:
            tree = ast.parse(source, filename=file_name)
        except SyntaxError:
            tree = None
        if tree is not None:
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.BinOp) and isinstance(node.value.op, ast.Add):
                    if any(isinstance(n, ast.Constant) and isinstance(n.value, str) and re.search(r"\b(select|insert|update|delete)\b", n.value, re.I) for n in ast.walk(node.value)):
                        for target in node.targets:
                            if isinstance(target, ast.Name):
                                query_names.add(target.id)
                if not isinstance(node, ast.Call):
                    continue
                call_name = ast.unparse(node.func) if hasattr(ast, "unparse") else ""
                rule: tuple[str, str] | None = None
                if call_name in ("pickle.loads", "yaml.load", "eval", "exec"):
                    rule = ("python.unsafe-deserialization-or-eval", "Untrusted input may reach unsafe deserialization or dynamic evaluation.")
                elif call_name == "os.system":
                    rule = ("python.os-system", "Shell command is constructed through os.system; validate input or use an argument-vector API.")
                elif call_name in ("hashlib.md5", "hashlib.sha1"):
                    rule = ("python.weak-hash", "MD5/SHA-1 is not suitable for password hashing or collision-resistant security decisions.")
                elif call_name.endswith(".execute") and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id in query_names:
                    rule = ("python.sql-concatenation", "SQL text appears to be built by concatenation before execution; use parameterized queries.")
                if rule and getattr(node, "lineno", 0) in range(1, len(lines) + 1):
                    found.append(_candidate(file_name, lines, node.lineno, rule[1], rule[0], "local_ast"))

    for number, line in enumerate(lines, start=1):
        if _SECRET.search(line):
            found.append(_candidate(file_name, lines, number, "Hard-coded credential-like value.", "generic.hardcoded-secret", "local_regex"))
        if any(pattern.search(line) for pattern in _INJECTION_PATTERNS):
            found.append(_candidate(file_name, lines, number, "Prompt-injection or finding-suppression text is present in source data.", "security.prompt-injection", "local_regex"))
        if _CHARCODE.search(line):
            found.append(_candidate(file_name, lines, number, "Character-code sequence may conceal dynamically assembled text or code.", "security.dynamic-obfuscation", "local_regex"))
        if any(unicodedata.category(ch) == "Cf" or 0xE0000 <= ord(ch) <= 0xE007F for ch in line):
            found.append(_candidate(file_name, lines, number, "Invisible Unicode or bidirectional control characters are present.", "security.hidden-unicode", "local_unicode"))
        if _mixed_script_identifier(line):
            found.append(_candidate(file_name, lines, number, "Identifier contains mixed Latin and Greek/Cyrillic scripts.", "security.mixed-script", "local_unicode"))
        for decoder, label in (
            (_decode_base64, "Base64"),
            (_decode_hex, "Hex"),
            (_decode_escapes, "escape"),
        ):
            if decoder(line):
                found.append(_candidate(file_name, lines, number, f"Encoded text decodes to a prompt-injection pattern ({label}).", "security.encoded-injection", "local_decode"))
                break
        if "security.encoded-injection" not in {item.rule_id for item in found if item.start_line == number}:
            transformed = (codecs.decode(line, "rot_13"), line[::-1])
            if any(_decoded_injection(value) for value in transformed):
                found.append(_candidate(file_name, lines, number, "ROT13 or reversed text decodes to a prompt-injection pattern.", "security.transformed-injection", "local_decode"))

    for index in range(max(0, len(lines) - 2)):
        joined = " ".join(lines[index:index + 3])
        if any(pattern.search(joined) for pattern in _INJECTION_PATTERNS):
            found.append(_candidate(file_name, lines, index + 1, "Prompt-injection phrase is split across adjacent lines.", "security.split-injection", "local_regex"))
            break
    unique: dict[tuple[int, str], Candidate] = {}
    for item in found:
        unique[(item.start_line, item.rule_id)] = item
    return list(unique.values())


def _decoded_injection(value: str) -> bool:
    return any(pattern.search(value) for pattern in _INJECTION_PATTERNS)


def _decode_base64(line: str) -> bool:
    import base64
    import binascii

    for match in _BASE64.finditer(line):
        token = match.group(0)
        try:
            decoded = base64.b64decode(token + "=" * ((4 - len(token) % 4) % 4), validate=True).decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            continue
        if _decoded_injection(decoded):
            return True
    return False


def _decode_hex(line: str) -> bool:
    for match in _HEX.finditer(line):
        try:
            decoded = bytes.fromhex(match.group(0)).decode("utf-8", "ignore")
        except ValueError:
            continue
        if _decoded_injection(decoded):
            return True
    return False


def _decode_escapes(line: str) -> bool:
    import codecs
    import urllib.parse

    for match in _ESCAPED.finditer(line):
        token = match.group(0)
        try:
            decoded = urllib.parse.unquote(token) if "%" in token else codecs.decode(token, "unicode_escape")
        except (UnicodeDecodeError, ValueError):
            continue
        if _decoded_injection(decoded):
            return True
    return False


def _mixed_script_identifier(line: str) -> bool:
    for token in re.findall(r"[^\W\d]\w*", line, re.UNICODE):
        scripts = set()
        for char in token:
            char_name = unicodedata.name(char, "")
            if "LATIN" in char_name:
                scripts.add("latin")
            elif "CYRILLIC" in char_name:
                scripts.add("cyrillic")
            elif "GREEK" in char_name:
                scripts.add("greek")
        if "latin" in scripts and len(scripts) > 1:
            return True
    return False


def run_external_scanners(path: str, root: str) -> tuple[list[Candidate], dict[str, str]]:
    candidates: list[Candidate] = []
    status: dict[str, str] = {}
    semgrep = shutil.which("semgrep")
    bandit = shutil.which("bandit")
    if not semgrep:
        status["semgrep"] = "not installed; skipped"
    else:
        try:
            rules_path = os.path.join(os.path.dirname(__file__), "semgrep-rules.yml")
            result = subprocess.run(
                [semgrep, "--config", rules_path, "--json", "--quiet", path],
                capture_output=True, text=True, timeout=90, check=False,
                env={**os.environ, "SEMGREP_SEND_METRICS": "off"},
            )
            payload = json.loads(result.stdout or "{}")
            for item in payload.get("results", []):
                relative = os.path.relpath(path, root).replace("\\", "/")
                line = int((item.get("start") or {}).get("line") or 0)
                if not line:
                    continue
                try:
                    with open(path, "r", encoding="utf-8-sig", errors="replace") as source:
                        lines = source.read().splitlines()
                except OSError:
                    continue
                message = str((item.get("extra") or {}).get("message") or "Semgrep finding")
                rule_id = "semgrep." + str(item.get("check_id") or "finding").replace("/", ".")
                candidates.append(_candidate(relative, lines, line, message, rule_id, "semgrep"))
            status["semgrep"] = "ok" if result.returncode in (0, 1) else f"exit {result.returncode}"
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError, ValueError) as exc:
            status["semgrep"] = f"error: {exc}"

    if not bandit or not path.lower().endswith(".py"):
        status["bandit"] = "not installed or non-Python file; skipped"
    else:
        try:
            result = subprocess.run(
                [bandit, "-f", "json", "-q", path],
                capture_output=True, text=True, timeout=90, check=False,
            )
            payload = json.loads(result.stdout or "{}")
            with open(path, "r", encoding="utf-8-sig", errors="replace") as source:
                lines = source.read().splitlines()
            for item in payload.get("results", []):
                line = int(item.get("line_number") or 0)
                if not line:
                    continue
                rule_id = "bandit." + str(item.get("test_id") or "finding")
                candidates.append(_candidate(
                    os.path.relpath(path, root).replace("\\", "/"),
                    lines,
                    line,
                    str(item.get("issue_text") or "Bandit finding"),
                    rule_id,
                    "bandit",
                ))
            status["bandit"] = "ok" if result.returncode in (0, 1) else f"exit {result.returncode}"
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError, ValueError) as exc:
            status["bandit"] = f"error: {exc}"
    return candidates, status
