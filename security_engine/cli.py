from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from .benchmark import benchmark_markdown, run_benchmark
from .engine import SecurityScanner
from .github import GitHubError, upload_sarif
from .sarif import report_to_sarif


def _write_json(path: str, payload: Any) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as output:
        json.dump(payload, output, ensure_ascii=False, indent=2)
        output.write("\n")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="triageguard",
        description="TriageGuard: yerel/AI destekli çok aşamalı savunma amaçlı kod güvenlik tarayıcısı.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser("scan", help="Dosya veya klasörü tara.")
    scan.add_argument("path", help="Taranacak dosya veya klasör")
    scan.add_argument("--language", choices=("tr", "en"), default="en", help="CLI output language.")
    scan.add_argument("--benchmark", metavar="TRUTH_JSON", help="En az 3 koşumla ground-truth ölçümü yap.")
    scan.add_argument("--runs", type=int, default=3, help="Benchmark koşum adedi (en az 3).")
    scan.add_argument("--output", help="JSON rapor/benchmark JSON çıkış dosyası.")
    scan.add_argument("--sarif", help="SARIF 2.1.0 rapor dosyası.")
    scan.add_argument("--upload-sarif", action="store_true", help="SARIF'i GitHub Code Scanning API'ye yükle.")
    scan.add_argument("--offline", action="store_true", help="Yalnızca yerel/harici statik kurallar; API çağrısı yapma.")
    scan.add_argument("--provider", choices=("anthropic", "openai", "gemini", "openai-compatible"))
    scan.add_argument("--model1", help="Ucuz triage modeli; AI_SECURITY_MODEL1 ile aynı.")
    scan.add_argument("--model2", help="Güçlü adjudication modeli; AI_SECURITY_MODEL2 ile aynı.")
    scan.add_argument("--max-file-bytes", type=int, default=200_000)
    scan.add_argument("--max-candidates-per-file", type=int)
    scan.add_argument("--max-model2-calls", type=int)
    scan.add_argument("--max-model2-tokens", type=int)
    scan.add_argument(
        "--deep",
        action="store_true",
        help="Daha kapsamlı AI incelemesi; API faturası ve tarama süresi artabilir.",
    )
    scan.add_argument("--fail-on", choices=("none", "low", "medium", "high", "critical"), default="high")
    return parser


def _resolve_scan_limits(args: argparse.Namespace) -> dict[str, int | None]:
    def configured(cli_value: int | None, env_name: str, deep_default: int) -> int | None:
        if cli_value is not None:
            return cli_value
        if args.deep and env_name not in os.environ:
            return deep_default
        return None

    return {
        "max_candidates_per_file": configured(
            args.max_candidates_per_file, "MAX_CANDIDATES_PER_FILE", 30,
        ),
        "max_model2_calls": configured(
            args.max_model2_calls, "AI_SECURITY_MAX_MODEL2_CALLS", 60,
        ),
        "max_model2_tokens": configured(
            args.max_model2_tokens, "AI_SECURITY_MAX_MODEL2_TOKENS", 200_000,
        ),
    }


def _fail_threshold(report: dict[str, Any], threshold: str) -> bool:
    if threshold == "none":
        return False
    score = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    minimum = score[threshold]
    return any(score.get(str(item.get("severity", "info")).lower(), 0) >= minimum for item in report.get("findings", []))


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    english = args.language == "en"
    if args.max_file_bytes <= 0:
        print(
            "--max-file-bytes must be positive." if english else "--max-file-bytes pozitif olmalı.",
            file=sys.stderr,
        )
        return 2
    if args.max_candidates_per_file is not None and args.max_candidates_per_file <= 0:
        print(
            "--max-candidates-per-file must be positive."
            if english else "--max-candidates-per-file pozitif olmalı.",
            file=sys.stderr,
        )
        return 2
    if args.max_model2_calls is not None and args.max_model2_calls < 0:
        print(
            "--max-model2-calls cannot be negative."
            if english else "--max-model2-calls negatif olamaz.",
            file=sys.stderr,
        )
        return 2
    if args.max_model2_tokens is not None and args.max_model2_tokens < 0:
        print(
            "--max-model2-tokens cannot be negative."
            if english else "--max-model2-tokens negatif olamaz.",
            file=sys.stderr,
        )
        return 2
    limits = _resolve_scan_limits(args)

    if args.benchmark:
        try:
            result = run_benchmark(
                args.path,
                args.benchmark,
                args.runs,
                offline=args.offline,
                model1_provider=args.provider,
                model1=args.model1,
                model2_provider=args.provider,
                model2=args.model2,
                max_file_bytes=args.max_file_bytes,
                **limits,
                deep_analysis=args.deep,
            )
        except (OSError, ValueError, json.JSONDecodeError, RuntimeError) as exc:
            label = "Benchmark failed" if english else "Benchmark başarısız"
            print(f"{label}: {exc}", file=sys.stderr)
            return 2
        report_json = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
        markdown = benchmark_markdown(result, language=args.language)
        if args.output:
            _write_json(args.output, result)
            md_path = os.path.splitext(args.output)[0] + ".md"
            with open(md_path, "w", encoding="utf-8", newline="\n") as output:
                output.write(markdown)
            labels = ("Benchmark JSON", "Benchmark Markdown") if english else ("Benchmark JSON", "Benchmark Markdown")
            print(f"{labels[0]}: {args.output}\n{labels[1]}: {md_path}")
        else:
            print(markdown)
        return 0

    scanner = SecurityScanner(
        model1_provider=args.provider,
        model1=args.model1,
        model2_provider=args.provider,
        model2=args.model2,
        offline=args.offline,
        max_file_bytes=args.max_file_bytes,
        **limits,
        deep_analysis=args.deep,
    )
    try:
        report = scanner.scan(args.path).to_dict()
    except (OSError, ValueError, RuntimeError) as exc:
        label = "Scan could not start" if english else "Tarama başlatılamadı"
        print(f"{label}: {exc}", file=sys.stderr)
        return 2
    if args.output:
        _write_json(args.output, report)
    print(
        (
            f"Files: {report['stats'].get('files_scanned', 0)} | Candidates: {len(report['candidates'])} | "
            f"Confirmed: {len(report['findings'])} | Model 2 calls: {report['stats'].get('model2_calls', 0)}"
        ) if english else (
            f"Dosya: {report['stats'].get('files_scanned', 0)} | Aday: {len(report['candidates'])} | "
            f"Onaylı: {len(report['findings'])} | Model 2 çağrısı: {report['stats'].get('model2_calls', 0)}"
        )
    )
    for tool, status in sorted(report["tool_status"].items()):
        if status != "ok":
            label = "TOOL" if english else "ARAÇ"
            print(f"{label} {tool}: {status}", file=sys.stderr)
    for item in report["rejected_candidates"]:
        print(
            f"REJECTED {item.get('file', '')} {item.get('candidate_id', '')}: {item.get('reason', 'invalid candidate')}",
            file=sys.stderr,
        )
    for decision in report["decisions"]:
        if decision.get("status") == "false_positive":
            print(
                f"FALSE_POSITIVE {decision.get('candidate_id', '')}: {decision.get('reason', '')}",
                file=sys.stderr,
            )
    if report["errors"]:
        for error in report["errors"]:
            print(f"ERROR: {error}", file=sys.stderr)
    if args.sarif or args.upload_sarif:
        sarif = report_to_sarif(report)
        sarif_path = args.sarif or "security-results.sarif"
        _write_json(sarif_path, sarif)
        print(f"SARIF: {sarif_path}")
        if args.upload_sarif:
            try:
                response = upload_sarif(sarif)
                print(f"GitHub SARIF upload: {response.get('id', 'queued')}")
            except GitHubError as exc:
                label = "GitHub SARIF upload failed" if english else "GitHub SARIF yüklemesi başarısız"
                print(f"{label}: {exc}", file=sys.stderr)
                return 2
    if report["errors"]:
        return 2
    if any("error:" in status.lower() for status in report["tool_status"].values()):
        return 2
    return 1 if _fail_threshold(report, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
