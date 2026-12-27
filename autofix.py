from __future__ import annotations

import argparse
import json

from security_engine.autofix import AutoFixError, apply_confirmed_patches


def main() -> int:
    parser = argparse.ArgumentParser(description="Confirmed model patches: isolated Docker test and optional GitHub PR.")
    parser.add_argument("--report", required=True, help="Security CLI JSON report")
    parser.add_argument("--workspace", default=".", help="Repository root to copy into the disposable sandbox")
    parser.add_argument("--test-command", required=True, help="Command executed in network-disabled Docker sandbox")
    parser.add_argument("--create-pr", action="store_true", help="After tests pass, create a branch/PR using GitHub REST API")
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--result", default="autofix-result.json")
    args = parser.parse_args()
    try:
        result = apply_confirmed_patches(
            args.report, args.workspace, args.test_command,
            create_pr=args.create_pr, timeout=args.timeout, result_path=args.result,
        )
    except (OSError, ValueError, AutoFixError) as exc:
        print(f"Auto-fix durduruldu: {exc}")
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["status"] in ("tested", "pull_request_created") else 1


if __name__ == "__main__":
    raise SystemExit(main())
