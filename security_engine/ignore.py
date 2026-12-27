from __future__ import annotations

import fnmatch
import os
import posixpath
from pathlib import Path


DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", "venv", ".venv",
    "env", ".tox", "dist", "build", "target", ".mypy_cache", ".pytest_cache",
}
DEFAULT_LOCK_NAMES = {
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock",
    "pipfile.lock", "cargo.lock", "gemfile.lock", "composer.lock",
}
DEFAULT_SENSITIVE_NAMES = {".env", ".git-credentials", "credentials.json"}
DEFAULT_SENSITIVE_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".secret"}
DEFAULT_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".go",
    ".rs", ".rb", ".php", ".cs", ".c", ".h", ".cpp", ".hpp", ".sql",
    ".sh", ".ps1", ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg",
    ".conf", ".xml", ".html", ".dockerfile",
}
DEFAULT_MAX_FILE_BYTES = 200_000


def load_scanignore(root: str) -> list[str]:
    path = os.path.join(root, ".scanignore")
    try:
        with open(path, "r", encoding="utf-8-sig") as source:
            return [
                line.strip().replace("\\", "/")
                for line in source
                if line.strip() and not line.lstrip().startswith("#")
            ]
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise RuntimeError(f".scanignore okunamadı: {exc}") from exc


def _custom_ignored(relative_path: str, patterns: list[str]) -> bool:
    ignored = False
    for raw_pattern in patterns:
        negate = raw_pattern.startswith("!")
        pattern = raw_pattern[1:] if negate else raw_pattern
        if not pattern:
            continue
        normalized = pattern.lstrip("/")
        if (
            fnmatch.fnmatchcase(relative_path, normalized)
            or relative_path.startswith(normalized.rstrip("/") + "/")
        ):
            ignored = not negate
    return ignored


def is_ignored(relative_path: str, patterns: list[str]) -> bool:
    normalized = posixpath.normpath(relative_path.replace("\\", "/"))
    if normalized == ".." or normalized.startswith("../") or normalized.startswith("/"):
        return True
    parts = normalized.split("/")
    if any(part.lower() in DEFAULT_EXCLUDED_DIRS for part in parts):
        return True
    basename = Path(normalized).name.lower()
    if basename in DEFAULT_LOCK_NAMES or basename in DEFAULT_SENSITIVE_NAMES:
        return True
    if basename.startswith(".env.") and basename != ".env.example":
        return True
    if Path(basename).suffix in DEFAULT_SENSITIVE_SUFFIXES:
        return True
    return _custom_ignored(normalized, patterns)


def collect_files(
    path: str,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    extensions: set[str] | None = None,
) -> tuple[str, list[str], list[dict[str, str]]]:
    target = os.path.abspath(path)
    if not os.path.exists(target):
        raise FileNotFoundError(f"Tarama yolu bulunamadı: {path}")
    if os.path.islink(target):
        raise ValueError("Sembolik bağlantılar güvenlik için taranmıyor.")
    root = target if os.path.isdir(target) else os.path.dirname(target)
    root = os.path.abspath(root)
    allow = extensions or DEFAULT_EXTENSIONS
    patterns = load_scanignore(root)
    files: list[str] = []
    skipped: list[dict[str, str]] = []

    if os.path.isfile(target):
        candidates = [target]
    else:
        candidates = []
        for current, dirs, names in os.walk(root, topdown=True, followlinks=False):
            rel_dir = os.path.relpath(current, root).replace("\\", "/")
            dirs[:] = [
                name for name in dirs
                if name not in DEFAULT_EXCLUDED_DIRS
                and not os.path.islink(os.path.join(current, name))
                and not is_ignored(
                    (name if rel_dir == "." else f"{rel_dir}/{name}").replace("\\", "/"),
                    patterns,
                )
            ]
            for name in names:
                full = os.path.join(current, name)
                relative = os.path.relpath(full, root).replace("\\", "/")
                if not os.path.islink(full) and not is_ignored(relative, patterns):
                    candidates.append(full)

    for full in sorted(candidates):
        relative = os.path.relpath(full, root).replace("\\", "/")
        if is_ignored(relative, patterns):
            skipped.append({"file": relative, "reason": "ignore kuralı"})
            continue
        suffix = Path(full).suffix.lower()
        if suffix not in allow and Path(full).name.lower() not in (".env.example", "dockerfile"):
            skipped.append({"file": relative, "reason": "uzantı izin listesinde değil"})
            continue
        try:
            size = os.path.getsize(full)
        except OSError as exc:
            skipped.append({"file": relative, "reason": f"dosya bilgisi okunamadı: {exc}"})
            continue
        if size > max_file_bytes:
            skipped.append({"file": relative, "reason": f"dosya boyutu {max_file_bytes} baytı aşıyor"})
            continue
        if not os.path.isfile(full):
            continue
        files.append(full)
    return root, files, skipped
