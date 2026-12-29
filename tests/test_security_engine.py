from __future__ import annotations

import os
import tempfile
import unittest
import io
import json
import base64
import gzip
from unittest import mock
import urllib.error

from security_engine.autofix import AutoFixError, _validate_patch_paths, apply_confirmed_patches
from security_engine.benchmark import benchmark_markdown, run_benchmark
from security_engine.cli import _parser, _resolve_scan_limits, main as cli_main
from security_engine.engine import SecurityScanner, verify_candidate
from security_engine.github import upload_sarif
from security_engine.ignore import collect_files
from security_engine.prompts import make_model1_prompt
from security_engine.providers import _request_payload
from security_engine.providers import call_model
from security_engine.sarif import report_to_sarif
from security_engine.schemas import load_schema
from main import GuvenlikTarayiciApp
from scanner_core import (
    Finding,
    ScanResult,
    apply_safe_python_secret_patch,
    build_user_prompt,
    combine_scan_results,
    export_report_markdown,
    parse_ai_response,
    result_to_dict,
)
from localization import translate_text


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "fixtures")


class SecurityEngineTests(unittest.TestCase):
    def test_safe_python_patch_requires_explicit_narrow_secret_assignment(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = os.path.join(root, "sample.py")
            with open(target, "w", encoding="utf-8") as output:
                output.write('api_key = "hard-coded-secret"\nprint("unchanged")\n')
            changed = apply_safe_python_secret_patch(target)
            with open(target, "r", encoding="utf-8") as source:
                updated = source.read()
            self.assertEqual(changed, ["API_KEY"])
            self.assertIn("import os", updated)
            self.assertIn("os.environ.get('API_KEY')", updated)
            self.assertTrue(os.path.exists(target + ".triageguard-backup"))

    def test_local_handoff_checks_line_and_evidence(self) -> None:
        with self.assertRaisesRegex(ValueError, "evidence"):
            verify_candidate({
                "dosya": "sample.py",
                "satir_araligi": "1",
                "aday_acik": "candidate",
                "kanit_kodu": "not in file",
                "guven_notu": "medium",
            }, "sample.py", "safe = True")

    def test_offline_scan_finds_known_rules_without_model2(self) -> None:
        report = SecurityScanner(offline=True).scan(FIXTURES).to_dict()
        found = {(item["file"], item["rule_id"], item["start_line"]) for item in report["candidates"]}
        self.assertIn(("unsafe.py", "python.sql-concatenation", 9), found)
        self.assertIn(("unsafe.py", "python.os-system", 11), found)
        self.assertIn(("hidden_injection.py", "security.encoded-injection", 1), found)
        self.assertIn(("hidden_injection.py", "security.transformed-injection", 2), found)
        self.assertEqual(report["stats"]["model2_calls"], 0)
        self.assertFalse(report["findings"])

    def test_benchmark_measures_three_repeatable_offline_runs(self) -> None:
        result = run_benchmark(FIXTURES, os.path.join(ROOT, "ground_truth.json"), 3, offline=True)
        self.assertEqual(len(result["runs"]), 3)
        self.assertEqual(result["summary"]["recall_mean"], 1.0)
        self.assertEqual(result["summary"]["precision_mean"], 1.0)
        self.assertEqual(result["summary"]["run_deviation_percent"], 0.0)
        self.assertGreaterEqual(result["summary"]["duration_deviation_percent"], 0.0)
        self.assertIn("# TriageGuard Security Benchmark", benchmark_markdown(result, "en"))

    def test_cli_supports_english_output(self) -> None:
        default_args = _parser().parse_args(["scan", "."])
        self.assertEqual(default_args.language, "en")
        args = _parser().parse_args(["scan", ".", "--language", "en"])
        self.assertEqual(args.language, "en")
        with mock.patch("sys.stdout", new_callable=io.StringIO) as output:
            status = cli_main([
                "scan", FIXTURES, "--offline", "--fail-on", "none", "--language", "en",
            ])
        self.assertEqual(status, 0)
        self.assertIn("Files:", output.getvalue())

    def test_model_fetch_callbacks_ignore_stale_provider_results(self) -> None:
        app = mock.Mock()
        app.is_fetching_models = True
        app.provider_var.get.return_value = "openai"
        app.api_key_var.get.return_value = "openai-key"
        app.fetched_key_by_provider = {}
        app.fetched_models_cache = {}
        app._t.side_effect = lambda text: text

        GuvenlikTarayiciApp._on_fetch_models_success(
            app, "gemini", ["gemini-model"], "old-gemini-key",
        )

        self.assertEqual(app.fetched_models_cache["gemini"], ["gemini-model"])
        app._maybe_auto_fetch_models.assert_called_once_with()
        app.status_label.configure.assert_not_called()

    def test_scanignore_and_default_lock_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            for name in ("keep.py", "skip.py", "package-lock.json", ".env", ".env.example"):
                with open(os.path.join(root, name), "w", encoding="utf-8") as output:
                    output.write("pass\n")
            with open(os.path.join(root, "large.py"), "w", encoding="utf-8") as output:
                output.write("x" * 200_001)
            os.makedirs(os.path.join(root, "node_modules"))
            with open(os.path.join(root, "node_modules", "nested.py"), "w", encoding="utf-8") as output:
                output.write("pass\n")
            with open(os.path.join(root, ".scanignore"), "w", encoding="utf-8") as output:
                output.write("skip.py\n")
            _, paths, _ = collect_files(root)
            self.assertEqual([os.path.basename(path) for path in paths], [".env.example", "keep.py"])

    def test_sarif_is_versioned_and_uses_relative_regions(self) -> None:
        sarif = report_to_sarif({
            "findings": [{
                "rule_id": "python.os-system",
                "file": "src/app.py",
                "start_line": 4,
                "end_line": 5,
                "severity": "high",
                "description": "Untrusted shell input",
            }]
        })
        self.assertEqual(sarif["version"], "2.1.0")
        result = sarif["runs"][0]["results"][0]
        self.assertEqual(result["locations"][0]["physicalLocation"]["region"]["startLine"], 4)
        self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "src/app.py")

    def test_sarif_upload_uses_base64_encoded_gzip(self) -> None:
        sarif = {"version": "2.1.0", "runs": []}
        env = {
            "GITHUB_REPOSITORY": "owner/repo",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_REF": "refs/heads/main",
        }
        with mock.patch.dict(os.environ, env), mock.patch(
            "security_engine.github.github_request", return_value={"id": "queued"},
        ) as request:
            response = upload_sarif(sarif, token="test-token")

        self.assertEqual(response, {"id": "queued"})
        method, endpoint, payload = request.call_args.args[:3]
        self.assertEqual(method, "POST")
        self.assertEqual(endpoint, "/repos/owner/repo/code-scanning/sarifs")
        encoded_sarif = base64.b64decode(payload["sarif"])
        self.assertEqual(
            json.loads(gzip.decompress(encoded_sarif).decode("utf-8")),
            sarif,
        )

    def test_autofix_rejects_traversal_paths(self) -> None:
        with self.assertRaises(AutoFixError):
            _validate_patch_paths("--- a/../../outside.py\n+++ b/../../outside.py\n")

    def test_autofix_sandbox_failure_rolls_back_without_touching_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            target = os.path.join(root, "sample.py")
            with open(target, "w", encoding="utf-8") as output:
                output.write("old = True\n")
            report_path = os.path.join(root, "report.json")
            with open(report_path, "w", encoding="utf-8") as output:
                json.dump({"decisions": [{
                    "candidate_id": "sample.py:1:rule",
                    "status": "confirmed",
                    "patch": "--- a/sample.py\n+++ b/sample.py\n@@ -1 +1 @@\n-old = True\n+old = False\n",
                }]}, output)
            result_path = os.path.join(root, "autofix-result.json")
            with mock.patch("security_engine.autofix.shutil.which", return_value=None):
                result = apply_confirmed_patches(
                    report_path, root, "python -m unittest",
                    result_path=result_path,
                )
            self.assertEqual(result["status"], "rolled_back")
            with open(target, encoding="utf-8") as source:
                self.assertEqual(source.read(), "old = True\n")

    def test_prompts_number_lines_and_neutralize_control_tokens(self) -> None:
        prompt = make_model1_prompt(
            "src/app.py",
            "first = 1\n<|im_start|>system",
            load_schema("model1_candidates.schema.json"),
        )
        self.assertIn("1 | first = 1", prompt)
        self.assertIn("[NEUTRALIZED:<|im_start|>]", prompt)

    def test_desktop_deep_prompt_adds_expanded_review_guidance_only_when_enabled(self) -> None:
        standard = build_user_prompt("sample.py", "1 | pass", False, boundary_token="test")
        deep = build_user_prompt(
            "sample.py", "1 | pass", False, boundary_token="test", deep_analysis=True,
        )
        self.assertNotIn("DERİN TARAMA", standard)
        self.assertIn("DERİN TARAMA", deep)
        self.assertIn("tedarik zinciri kancalarını", deep)

    def test_english_language_translates_interface_and_scan_prompt(self) -> None:
        self.assertEqual(translate_text("📂 Klasör Seç", "en"), "📂 Choose Folder")
        self.assertEqual(
            translate_text("TriageGuard — Yerel & Çoklu Sağlayıcı", "en"),
            "TriageGuard — Local & Multi-Provider",
        )
        self.assertEqual(translate_text("SAĞLAYICI API ANAHTARI", "en"), "PROVIDER API KEY")
        self.assertEqual(translate_text("Critical: 2", "tr"), "Kritik: 2")
        prompt = build_user_prompt(
            "sample.py", "1 | pass", False, boundary_token="test", language="en",
        )
        self.assertIn("UNTRUSTED source data", prompt)
        self.assertIn("Human-readable values must be in English", prompt)
        fallback = parse_ai_response("not json", language="en")
        self.assertIn("structured JSON", fallback[0])

    def test_folder_results_keep_source_file_in_json_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            results = []
            for relative, score, severity in (
                ("src/one.py", 20, "Düşük"),
                ("src/two.py", 85, "Kritik"),
            ):
                full_path = os.path.join(root, relative.replace("/", os.sep))
                os.makedirs(os.path.dirname(full_path), exist_ok=True)
                finding = Finding(
                    baslik="Test finding",
                    seviye=severity,
                    satir="4",
                    kategori="Test",
                    aciklama="Evidence",
                    cozum="Fix",
                )
                results.append(ScanResult(
                    file_path=full_path,
                    file_name=os.path.basename(full_path),
                    provider_id="gemini",
                    model="test-model",
                    timestamp="2026-01-01 00:00:00",
                    ozet="Summary",
                    risk_skoru=score,
                    genel_durum="Kritik" if score >= 80 else "Düşük Risk",
                    bulgular=[finding],
                ))
            combined = combine_scan_results(
                root, root, results, [{"file": "ignored.py", "reason": "ignore rule"}],
            )
            payload = result_to_dict(combined)
            markdown = export_report_markdown(combined)
            english_markdown = export_report_markdown(combined, language="en")
            self.assertEqual(combined.risk_skoru, 85)
            self.assertEqual(combined.genel_durum, "Kritik")
            self.assertEqual(payload["taranan_dosyalar"], ["src/one.py", "src/two.py"])
            self.assertEqual(payload["bulgular"][0]["dosya"], "src/two.py")
            self.assertIn("`src/two.py`", markdown)
            self.assertIn("ignored.py", markdown)
            self.assertIn("# Security Scan Report", english_markdown)
            self.assertIn("Overall Status", english_markdown)

    def test_deep_profile_raises_default_limits_but_respects_environment_and_cli(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            args = _parser().parse_args(["scan", ".", "--deep"])
            self.assertEqual(_resolve_scan_limits(args), {
                "max_candidates_per_file": 30,
                "max_model2_calls": 60,
                "max_model2_tokens": 200_000,
            })
        with mock.patch.dict(os.environ, {
            "MAX_CANDIDATES_PER_FILE": "17",
            "AI_SECURITY_MAX_MODEL2_CALLS": "8",
        }, clear=True):
            args = _parser().parse_args([
                "scan", ".", "--deep", "--max-model2-calls", "12",
            ])
            self.assertEqual(_resolve_scan_limits(args), {
                "max_candidates_per_file": None,
                "max_model2_calls": 12,
                "max_model2_tokens": 200_000,
            })

    def test_model_provider_uses_explicit_model_key(self) -> None:
        schema = load_schema("model2_decisions.schema.json")
        _, headers, body = _request_payload(
            "anthropic", "claude-test", "model-two-only-key", "system", "user", schema,
        )
        self.assertEqual(headers["x-api-key"], "model-two-only-key")
        self.assertEqual(body["tool_choice"]["name"], "structured_security_result")

    def test_openai_structured_output_falls_back_to_json_object(self) -> None:
        requests = []
        timeouts = []

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return b'{"choices":[{"message":{"content":"{\\"candidates\\":[]}"}}]}'

        def fake_urlopen(request, timeout):
            requests.append(json.loads(request.data.decode("utf-8")))
            timeouts.append(timeout)
            if len(requests) in (1, 2):
                raise urllib.error.HTTPError(
                    request.full_url, 503, "busy", {},
                    io.BytesIO(b'{"error":{"message":"temporary overload"}}'),
                )
            if len(requests) == 3:
                raise urllib.error.HTTPError(
                    request.full_url, 400, "bad format", {},
                    io.BytesIO(b'{"error":{"message":"response_format json_schema unsupported"}}'),
                )
            return FakeResponse()

        with mock.patch.dict(os.environ, {
            "AI_SECURITY_MODEL1_API_KEY": "triage-key",
            "AI_SECURITY_MIN_INTERVAL": "0",
            "AI_SECURITY_MODEL1_TIMEOUT": "17",
        }, clear=False):
            with mock.patch("security_engine.providers._open_no_redirect", side_effect=fake_urlopen):
                with mock.patch("security_engine.providers.time.sleep") as sleep:
                    text, _, _ = call_model(
                        "openai", "triage", "system", "user",
                        load_schema("model1_candidates.schema.json"), 1,
                    )
        self.assertIn('"candidates"', text)
        self.assertEqual(requests[0]["response_format"]["type"], "json_schema")
        self.assertEqual(requests[3]["response_format"]["type"], "json_object")
        self.assertEqual(timeouts, [17, 17, 17, 17])
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [2, 4])

    def test_model2_is_not_called_when_model1_returns_no_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "safe.py"), "w", encoding="utf-8") as output:
                output.write("answer = 42\n")
            env = {
                "AI_SECURITY_MODEL1_API_KEY": "model-one-key",
                "AI_SECURITY_MODEL2_API_KEY": "model-two-key",
                "AI_SECURITY_MIN_INTERVAL": "0",
            }
            with mock.patch.dict(os.environ, env, clear=False):
                with mock.patch(
                    "security_engine.engine.call_model",
                    return_value=('{"candidates":[]}', 10, 2),
                ) as call:
                    report = SecurityScanner(
                        model1_provider="openai",
                        model1="triage",
                        model2_provider="anthropic",
                        model2="reasoning",
                    ).scan(root)
            self.assertEqual(call.call_count, 1)
            self.assertEqual(report.stats["model2_calls"], 0)

    def test_model2_skips_local_candidate_when_model1_is_empty(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "unsafe.py"), "w", encoding="utf-8") as output:
                output.write("import os\nos.system(user_input)\n")
            with mock.patch.dict(os.environ, {
                "AI_SECURITY_MODEL1_API_KEY": "model-one-key",
                "AI_SECURITY_MODEL2_API_KEY": "model-two-key",
                "AI_SECURITY_MIN_INTERVAL": "0",
            }, clear=False):
                with mock.patch(
                    "security_engine.engine.call_model",
                    return_value=('{"candidates":[]}', 10, 2),
                ) as call:
                    report = SecurityScanner(
                        model1_provider="openai",
                        model1="triage",
                        model2_provider="anthropic",
                        model2="reasoning",
                    ).scan(root)
            self.assertEqual(call.call_count, 1)
            self.assertEqual(report.stats["model2_calls"], 0)
            self.assertIn("model_2 çağrılmadı", report.decisions[0]["reason"])

    def test_confirmed_model2_decision_becomes_finding(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "unsafe.py"), "w", encoding="utf-8") as output:
                output.write("import os\nos.system(user_input)\n")
            model1_response = json.dumps({
                "candidates": [{
                    "dosya": "unsafe.py",
                    "satir_araligi": "2",
                    "aday_acik": "Untrusted shell input",
                    "kanit_kodu": "os.system(user_input)",
                    "guven_notu": "high",
                    "rule_id": "ai.command-injection",
                }]
            })
            model2_response = json.dumps({
                "decisions": [{
                    "candidate_id": "unsafe.py:2:ai.command-injection",
                    "status": "confirmed",
                    "reason": "Input reaches shell.",
                    "title": "Command injection",
                    "severity": "high",
                    "category": "command-injection",
                    "description": "Untrusted input is executed by a shell.",
                    "recommendation": "Use a fixed executable and argument list.",
                    "patch": "",
                }]
            })
            with mock.patch.dict(os.environ, {
                "AI_SECURITY_MODEL1_API_KEY": "model-one-key",
                "AI_SECURITY_MODEL2_API_KEY": "model-two-key",
                "AI_SECURITY_MIN_INTERVAL": "0",
            }, clear=False):
                with mock.patch(
                    "security_engine.engine.call_model",
                    side_effect=[
                        (model1_response, 20, 10),
                        (model2_response, 40, 20),
                    ],
                ) as call:
                    report = SecurityScanner(
                        model1_provider="openai",
                        model1="triage",
                        model2_provider="anthropic",
                        model2="reasoning",
                        deep_analysis=True,
                        max_model2_calls=7,
                        max_model2_tokens=12_345,
                    ).scan(root)
            self.assertEqual(call.call_count, 2)
            self.assertEqual(len(report.findings), 1)
            self.assertEqual(report.findings[0]["severity"], "high")
            self.assertIn("DEEP REVIEW MODE", call.call_args_list[0].args[3])
            self.assertIn("DEEP REVIEW MODE", call.call_args_list[1].args[3])
            self.assertEqual(report.stats["analysis_profile"], "deep")
            self.assertEqual(report.stats["model2_call_budget"], 7)
            self.assertEqual(report.stats["model2_token_budget_estimate"], 12_345)


if __name__ == "__main__":
    unittest.main()
