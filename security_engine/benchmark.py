from __future__ import annotations

import json
import math
import os
import statistics
import time
from typing import Any

from .engine import SecurityScanner
from .ignore import DEFAULT_MAX_FILE_BYTES


def _match(truth_item: dict[str, Any], candidate: dict[str, Any]) -> bool:
    if truth_item.get("file") != candidate.get("file"):
        return False
    if truth_item.get("rule_id") != candidate.get("rule_id"):
        return False
    line = int(candidate.get("start_line") or 0)
    return int(truth_item.get("start_line", truth_item.get("line", 0))) <= line <= int(
        truth_item.get("end_line", truth_item.get("line", 0))
    )


def run_benchmark(
    path: str,
    truth_path: str,
    runs: int = 3,
    offline: bool = True,
    model1_provider: str | None = None,
    model1: str | None = None,
    model2_provider: str | None = None,
    model2: str | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_candidates_per_file: int | None = None,
    max_model2_calls: int | None = None,
    max_model2_tokens: int | None = None,
    deep_analysis: bool = False,
) -> dict[str, Any]:
    if runs < 3:
        raise ValueError("Benchmark ölçümü için en az 3 koşum gereklidir.")
    with open(truth_path, "r", encoding="utf-8-sig") as source:
        truth_data = json.load(source)
    cases = truth_data.get("cases")
    if not isinstance(cases, list):
        raise ValueError("truth.json kökünde cases dizisi bulunmalıdır.")
    expected = [
        {"file": case["file"], **finding}
        for case in cases
        for finding in case.get("expected", [])
    ]
    expected_files = {case["file"] for case in cases}
    run_rows: list[dict[str, Any]] = []
    elapsed_values: list[float] = []
    for run_index in range(1, runs + 1):
        scanner = SecurityScanner(
            offline=offline,
            model1_provider=model1_provider,
            model1=model1,
            model2_provider=model2_provider,
            model2=model2,
            max_file_bytes=max_file_bytes,
            max_candidates_per_file=max_candidates_per_file,
            max_model2_calls=max_model2_calls,
            max_model2_tokens=max_model2_tokens,
            deep_analysis=deep_analysis,
        )
        started = time.monotonic()
        report = scanner.scan(path).to_dict()
        elapsed = time.monotonic() - started
        elapsed_values.append(elapsed)
        adjudicated = int(report.get("stats", {}).get("model2_calls", 0)) > 0
        predictions = (
            (report.get("findings") or [])
            if adjudicated
            else (report.get("candidates") or [])
        )
        matched: set[int] = set()
        for prediction in predictions:
            for expected_index, truth_item in enumerate(expected):
                if expected_index not in matched and _match(truth_item, prediction):
                    matched.add(expected_index)
                    break
        tp = len(matched)
        fp = max(0, len(predictions) - tp)
        fn = max(0, len(expected) - tp)
        full_file_count = 0
        for case in cases:
            file_expected = [
                {"file": case["file"], **item}
                for item in case.get("expected", [])
            ]
            file_predictions = [
                item for item in predictions if item.get("file") == case["file"]
            ]
            matched_all = all(
                any(_match(item, prediction) for prediction in file_predictions)
                for item in file_expected
            )
            clean_decoy = bool(file_expected) or not file_predictions
            if matched_all and clean_decoy:
                full_file_count += 1
        precision = tp / (tp + fp) if tp + fp else 1.0
        recall = tp / (tp + fn) if tp + fn else 1.0
        run_rows.append({
            "run": run_index,
            "precision": precision,
            "recall": recall,
            "true_positives": tp,
            "false_positives": fp,
            "false_negatives": fn,
            "full_files": full_file_count,
            "expected_files": len(expected_files),
            "model2_candidates": int(report.get("stats", {}).get("model2_candidates", 0)),
            "evaluation_stage": "model_2 confirmed findings" if adjudicated else "candidate baseline",
            "elapsed_seconds": round(elapsed, 4),
            "errors": report.get("errors", []),
        })

    def deviation(key: str) -> float:
        values = [float(row[key]) for row in run_rows]
        mean = statistics.mean(values)
        if mean == 0:
            return 0.0 if max(values) == min(values) else 100.0
        return (max(values) - min(values)) / abs(mean) * 100.0

    ordered_times = sorted(elapsed_values)
    p95_index = max(0, math.ceil(0.95 * len(ordered_times)) - 1)
    return {
        "mode": (
            "offline deterministic local/static baseline"
            if offline or not (model1 or os.environ.get("AI_SECURITY_MODEL1"))
            else "configured model pipeline"
        ),
        "runs": run_rows,
        "summary": {
            "precision_mean": statistics.mean(row["precision"] for row in run_rows),
            "recall_mean": statistics.mean(row["recall"] for row in run_rows),
            "false_positives_mean": statistics.mean(row["false_positives"] for row in run_rows),
            "full_files_mean": statistics.mean(row["full_files"] for row in run_rows),
            "model2_candidates_total": sum(row["model2_candidates"] for row in run_rows),
            "total_seconds": round(sum(elapsed_values), 4),
            "p95_seconds": round(ordered_times[p95_index], 4),
            "run_deviation_percent": round(max(deviation("precision"), deviation("recall"), deviation("false_positives")), 2),
            "duration_deviation_percent": round(deviation("elapsed_seconds"), 2),
        },
    }


def benchmark_markdown(result: dict[str, Any], language: str = "en") -> str:
    if language not in {"tr", "en"}:
        raise ValueError("language must be 'tr' or 'en'")
    if language == "en":
        return _benchmark_markdown_en(result)
    lines = [
        "# TriageGuard Güvenlik Benchmark'ı",
        "",
        f"- **Mod:** {result['mode']}",
        f"- **Koşum:** {len(result['runs'])}",
        "- **Önemli:** Offline mod AI modellerini ölçmez; yalnızca yerel/harici statik aday motoru taban çizgisidir.",
        "",
        "| Koşum | Değerlendirme katmanı | Precision | Recall | FP | Dosya tam yakalama | Model 2 adayı | Süre (sn) |",
        "|---:|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in result["runs"]:
        full = f"{row['full_files']}/{row['expected_files']}"
        lines.append(
            f"| {row['run']} | {row['evaluation_stage']} | {row['precision']:.3f} | {row['recall']:.3f} | "
            f"{row['false_positives']} | {full} | {row['model2_candidates']} | {row['elapsed_seconds']:.4f} |"
        )
    summary = result["summary"]
    lines.extend([
        "",
        f"- **Ortalama precision / recall:** {summary['precision_mean']:.3f} / {summary['recall_mean']:.3f}",
        f"- **Model 2'ye taşınan toplam aday:** {summary['model2_candidates_total']}",
        f"- **Toplam süre / p95:** {summary['total_seconds']:.4f} sn / {summary['p95_seconds']:.4f} sn",
        f"- **Kalite metrikleri sapması:** {summary['run_deviation_percent']:.2f}%",
        f"- **Süre sapması:** {summary['duration_deviation_percent']:.2f}%",
    ])
    return "\n".join(lines) + "\n"


def _benchmark_markdown_en(result: dict[str, Any]) -> str:
    lines = [
        "# TriageGuard Security Benchmark",
        "",
        f"- **Mode:** {result['mode']}",
        f"- **Runs:** {len(result['runs'])}",
        "- **Note:** Offline mode does not measure AI models; it is a local/external static candidate baseline.",
        "",
        "| Run | Evaluation stage | Precision | Recall | FP | Fully detected files | Model 2 candidates | Duration (s) |",
        "|---:|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in result["runs"]:
        full = f"{row['full_files']}/{row['expected_files']}"
        stage = (
            "confirmed Model 2 findings"
            if row["evaluation_stage"] == "model_2 confirmed findings"
            else "candidate baseline"
        )
        lines.append(
            f"| {row['run']} | {stage} | {row['precision']:.3f} | {row['recall']:.3f} | "
            f"{row['false_positives']} | {full} | {row['model2_candidates']} | {row['elapsed_seconds']:.4f} |"
        )
    summary = result["summary"]
    lines.extend([
        "",
        f"- **Mean precision / recall:** {summary['precision_mean']:.3f} / {summary['recall_mean']:.3f}",
        f"- **Total candidates sent to Model 2:** {summary['model2_candidates_total']}",
        f"- **Total duration / p95:** {summary['total_seconds']:.4f} s / {summary['p95_seconds']:.4f} s",
        f"- **Quality metric deviation:** {summary['run_deviation_percent']:.2f}%",
        f"- **Duration deviation:** {summary['duration_deviation_percent']:.2f}%",
    ])
    return "\n".join(lines) + "\n"
