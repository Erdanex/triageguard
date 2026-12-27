from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import secrets
from pathlib import Path
from typing import Any
import urllib.parse

from .github import GitHubError, github_request
from .ignore import load_scanignore, is_ignored


_EXCLUDED_FILES = {".env", ".git-credentials", "credentials.json"}
_EXCLUDED_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".secret"}


class AutoFixError(RuntimeError):
    pass


def _validate_patch_paths(patch: str) -> set[str]:
    paths: set[str] = set()
    for line in patch.splitlines():
        if not (line.startswith("+++ ") or line.startswith("--- ")):
            continue
        value = line[4:].split("\t", 1)[0].strip()
        if value == "/dev/null":
            continue
        if value.startswith(("a/", "b/")):
            value = value[2:]
        normalized = value.replace("\\", "/")
        parts = normalized.split("/")
        if (
            not normalized
            or normalized.startswith("/")
            or re.match(r"^[A-Za-z]:", normalized)
            or any(part in ("", ".", "..", ".git") for part in parts)
        ):
            raise AutoFixError(f"Yama güvenli olmayan dosya yolu içeriyor: {value!r}")
        paths.add(normalized)
    if not paths:
        raise AutoFixError("Yama dosya değişikliği içermiyor.")
    return paths


def _copy_workspace(source: str, destination: str) -> None:
    root = os.path.abspath(source)
    if os.path.islink(root) or not os.path.isdir(root):
        raise AutoFixError("Auto-fix workspace gerçek bir dizin olmalıdır; symlink desteklenmez.")
    patterns = load_scanignore(root)
    for current, dirs, names in os.walk(root, topdown=True, followlinks=False):
        relative_dir = os.path.relpath(current, root).replace("\\", "/")
        dirs[:] = [
            name for name in dirs
            if name not in {".git", ".hg", ".svn", "node_modules", "__pycache__", "venv", ".venv", "dist", "build", "target"}
            and not os.path.islink(os.path.join(current, name))
            and not is_ignored(
                name if relative_dir == "." else f"{relative_dir}/{name}",
                patterns,
            )
        ]
        for name in names:
            full = os.path.join(current, name)
            relative = os.path.relpath(full, root).replace("\\", "/")
            if os.path.islink(full) or is_ignored(relative, patterns):
                continue
            if name in _EXCLUDED_FILES or (
                name.startswith(".env.") and name != ".env.example"
            ) or Path(name).suffix.lower() in _EXCLUDED_SUFFIXES:
                continue
            target = os.path.join(destination, relative)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copy2(full, target)


def _docker_path(path: str) -> str:
    return os.path.abspath(path).replace("\\", "/")


def _run_sandbox(workspace: str, patch_file: str, test_command: str, timeout: int) -> str:
    docker = shutil.which("docker")
    if not docker:
        raise AutoFixError("Docker kurulu değil; yamayı güvenli sandbox dışında çalıştırmayı reddettim.")
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with tempfile.TemporaryDirectory(prefix="security-autofix-build-") as context:
        shutil.copy2(os.path.join(repo_root, "Dockerfile.autofix"), os.path.join(context, "Dockerfile"))
        build = subprocess.run(
            [docker, "build", "--tag", "triageguard-autofix:latest", context],
            capture_output=True, text=True, timeout=600, check=False,
        )
        if build.returncode:
            raise AutoFixError(f"Docker sandbox image build failed:\n{build.stderr[-4000:]}")
    command = (
        "set -eu; cd /workspace; "
        "git init -q; git config user.name 'Security Autofix Sandbox'; "
        "git config user.email 'security-autofix@localhost'; "
        "git add -A; git -c commit.gpgsign=false commit --allow-empty -qm baseline; "
        "git apply --check /input/patch.diff; git apply /input/patch.diff; "
        + test_command
    )
    run = subprocess.run(
        [
            docker, "run", "--rm",
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=64",
            "--memory=1g",
            "--cpus=2",
            "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
            "--mount", f"type=bind,source={_docker_path(workspace)},target=/workspace",
            "--mount", f"type=bind,source={_docker_path(patch_file)},target=/input/patch.diff,readonly",
            "triageguard-autofix:latest",
            "/bin/sh", "-lc", command,
        ],
        capture_output=True, text=True, timeout=timeout, check=False,
    )
    if run.returncode:
        raise AutoFixError(
            f"Sandbox tests or patch validation failed (exit {run.returncode}); workspace discarded.\n"
            f"{(run.stdout + run.stderr)[-6000:]}"
        )
    return run.stdout[-6000:]


def _sandbox_git(workspace: str, arguments: list[str], timeout: int = 60) -> str:
    docker = shutil.which("docker")
    if not docker:
        raise AutoFixError("Docker kurulu değil; workspace sonucu alınamadı.")
    run = subprocess.run(
        [
            docker, "run", "--rm", "--network=none", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--pids-limit=64",
            "--memory=1g", "--cpus=2", "--read-only",
            "--mount", f"type=bind,source={_docker_path(workspace)},target=/workspace,readonly",
            "triageguard-autofix:latest", "git", "-C", "/workspace", *arguments,
        ],
        capture_output=True, text=True, timeout=timeout, check=False,
    )
    if run.returncode:
        raise AutoFixError(f"Sandbox git çıktısı alınamadı:\n{run.stderr[-3000:]}")
    return run.stdout


def _publish_pull_request(
    workspace: str,
    changed_paths: set[str],
    repo: str,
    base_branch: str,
    title: str,
) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise AutoFixError("GITHUB_REPOSITORY owner/repo biçiminde ayarlı değil.")
    encoded_branch = urllib.parse.quote(base_branch, safe="")
    ref_endpoint = f"/repos/{repo}/git/ref/heads/{encoded_branch}"
    base_ref = github_request("GET", ref_endpoint)
    base_sha = str((base_ref.get("object") or {}).get("sha") or "")
    if not re.fullmatch(r"[0-9a-fA-F]{40,64}", base_sha):
        raise AutoFixError("GitHub API base branch commit SHA döndürmedi.")
    base_commit = github_request("GET", f"/repos/{repo}/git/commits/{base_sha}")
    base_tree = str((base_commit.get("tree") or {}).get("sha") or "")
    if not base_tree:
        raise AutoFixError("Base commit tree bulunamadı.")

    tree_entries = []
    for relative in sorted(changed_paths):
        full = os.path.join(workspace, *relative.split("/"))
        if not os.path.isfile(full):
            raise AutoFixError(f"Silinen dosyalar otomatik PR'a alınmıyor: {relative}")
        with open(full, "rb") as source:
            contents = source.read()
        try:
            text = contents.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AutoFixError(f"UTF-8 olmayan dosya PR'a alınmıyor: {relative}") from exc
        blob = github_request("POST", f"/repos/{repo}/git/blobs", {
            "content": text,
            "encoding": "utf-8",
        })
        tree_entries.append({
            "path": relative,
            "mode": "100644",
            "type": "blob",
            "sha": blob["sha"],
        })
    tree = github_request("POST", f"/repos/{repo}/git/trees", {
        "base_tree": base_tree,
        "tree": tree_entries,
    })
    commit = github_request("POST", f"/repos/{repo}/git/commits", {
        "message": "Apply AI-reviewed security fixes",
        "tree": tree["sha"],
        "parents": [base_sha],
    })
    branch = f"ai-security-autofix-{int(time.time())}-{secrets.token_hex(4)}"
    github_request("POST", f"/repos/{repo}/git/refs", {
        "ref": f"refs/heads/{branch}",
        "sha": commit["sha"],
    })
    try:
        pr = github_request("POST", f"/repos/{repo}/pulls", {
            "title": title[:200],
            "head": branch,
            "base": base_branch,
            "body": "Yama model önerisidir; Docker sandbox içinde test edilmiştir. Birleştirme öncesi insan incelemesi gereklidir.",
        })
    except GitHubError:
        encoded_branch = urllib.parse.quote(branch, safe="")
        github_request("DELETE", f"/repos/{repo}/git/refs/heads/{encoded_branch}")
        raise
    return str(pr.get("html_url") or "")


def apply_confirmed_patches(
    report_path: str,
    workspace_path: str,
    test_command: str,
    create_pr: bool = False,
    timeout: int = 900,
    result_path: str = "autofix-result.json",
) -> dict[str, Any]:
    if not test_command.strip():
        raise AutoFixError("--test-command zorunludur.")
    with open(report_path, "r", encoding="utf-8-sig") as source:
        report = json.load(source)
    if not isinstance(report, dict) or not isinstance(report.get("decisions"), list):
        raise AutoFixError("Rapor biçimi geçersiz; decisions dizisi bulunamadı.")
    decisions = [
        item for item in report.get("decisions", [])
        if item.get("status") == "confirmed" and str(item.get("patch") or "").strip()
    ]
    if not decisions:
        raise AutoFixError("Test edilecek confirmed patch bulunamadı.")
    patches: list[str] = []
    allowed_paths: set[str] = set()
    for decision in decisions:
        patch = str(decision["patch"]).strip() + "\n"
        patch_paths = _validate_patch_paths(patch)
        candidate_id = str(decision.get("candidate_id") or "")
        candidate_file = candidate_id.rsplit(":", 2)[0]
        if not candidate_file or patch_paths != {candidate_file}:
            raise AutoFixError(
                "Her öneri yalnızca kendi bulgu dosyasını değiştirebilir; patch kapsamı reddedildi."
            )
        allowed_paths.update(patch_paths)
        patches.append(patch)
    combined = "\n".join(patches)
    result: dict[str, Any] = {
        "status": "rolled_back",
        "patch_count": len(patches),
        "paths": sorted(allowed_paths),
        "tests": "not run",
    }
    try:
        with tempfile.TemporaryDirectory(prefix="security-autofix-") as temporary:
            workspace = os.path.join(temporary, "workspace")
            os.makedirs(workspace)
            _copy_workspace(workspace_path, workspace)
            patch_file = os.path.join(temporary, "patch.diff")
            with open(patch_file, "w", encoding="utf-8", newline="\n") as output:
                output.write(combined)
            log = _run_sandbox(workspace, patch_file, test_command, timeout)
            result["tests"] = "passed"
            result["sandbox_log"] = log
            diff = _sandbox_git(workspace, ["diff", "--name-status", "HEAD"])
            actual_paths: set[str] = set()
            for entry in diff.splitlines():
                status, _, relative = entry.partition("\t")
                if status.startswith("D"):
                    raise AutoFixError(f"Silme işlemi güvenli PR kapsamına alınmıyor: {relative}")
                if status.startswith(("R", "C")):
                    raise AutoFixError("Rename/copy değişiklikleri otomatik PR kapsamına alınmıyor.")
                if status.startswith(("A", "M")):
                    actual_paths.add(relative.replace("\\", "/"))
            if not actual_paths:
                raise AutoFixError("Sandbox testlerinden sonra değişiklik kalmadı.")
            unexpected = actual_paths - allowed_paths
            if unexpected:
                raise AutoFixError(f"Yama izin verilen dosyalar dışına çıktı: {sorted(unexpected)}")
            result["status"] = "tested"
            result["changed_paths"] = sorted(actual_paths)
            if create_pr:
                repo = os.environ.get("GITHUB_REPOSITORY", "")
                base_branch = os.environ.get("GITHUB_BASE_REF") or os.environ.get("GITHUB_REF_NAME", "")
                if not base_branch:
                    raise AutoFixError("GITHUB_BASE_REF veya GITHUB_REF_NAME ayarlı değil.")
                result["pull_request"] = _publish_pull_request(
                    workspace, actual_paths, repo, base_branch,
                    "AI-reviewed security fixes",
                )
                result["status"] = "pull_request_created"
        return result
    except (OSError, subprocess.SubprocessError, GitHubError, ValueError, AutoFixError) as exc:
        result["status"] = "rolled_back"
        result["error"] = str(exc)
        return result
    finally:
        output_path = os.path.abspath(result_path)
        with open(output_path, "w", encoding="utf-8", newline="\n") as output:
            json.dump(result, output, ensure_ascii=False, indent=2)
            output.write("\n")
