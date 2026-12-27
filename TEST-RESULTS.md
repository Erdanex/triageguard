# Test and Benchmark Results

Validation was run from the GitHub upload package with Python 3.14 on 2026-12-27.

## Unit and regression tests

Command:

```powershell
py -3 -B -m unittest discover -s tests -v
```

Result: **19 tests passed, 0 failures** (0.232 seconds).

Coverage includes local scanning, file filters, prompt hardening, candidate verification,
Model 1/Model 2 handoff, deep-scan budget defaults, folder report aggregation, English prompt
and UI localization helpers, provider request fallback, SARIF output, and Auto-Fix rollback.
Some provider and Docker behaviors are tested with mocks.

## Offline benchmark

Command:

```powershell
py -3 -B cli.py scan fixtures --benchmark ground_truth.json --runs 3 --offline --language en --output benchmark-report.json
```

See `benchmark-report.md` and `benchmark-report.json` for the latest run values. This is a
deterministic local/static baseline and **does not demonstrate AI model quality or real-world
detection rates**. Live provider APIs, GitHub Code Scanning uploads/PR creation, and a live
Docker sandbox were not exercised in this validation.

## Additional UI/CLI smoke checks

The Tkinter window was initialized at its minimum 980×640 size; API/file and scan controls
remained visible, the left panel scrolled, and the UI remained functional when switched between
Turkish and English. An offline CLI scan and SARIF 2.1.0 JSON output also passed smoke checks.
