# TriageGuard — Local AI Code Security Scanner

Türkçe: [README.tr.md](README.tr.md).

A dependency-free Python desktop application and CLI named **TriageGuard** that scan code locally
and can send selected source files directly to an AI provider over HTTPS when you configure your own key.

## Features

- Dark Tkinter desktop UI with **Turkish and English** language selection.
- Gemini, OpenAI, and Anthropic providers; available models are fetched using your own API key.
- API keys are held in memory by the desktop app and are not written to disk.
- Scan individual files or folders. Folder scanning honors `.scanignore`, excludes common
  dependency/build directories and sensitive files, and applies a 200 KB per-file limit.
- Folder scans show the eligible/skipped file counts and ask for confirmation before sending
  each eligible file in a separate API request.
- Optional deep review may increase scan time and provider charges; the UI asks for confirmation.
- Local prompt-injection/Unicode checks, streamed model responses, structured findings, Markdown
  export, and JSON copy.
- CLI, two-model review pipeline, SARIF 2.1.0, GitHub Action, offline benchmark, and opt-in
  sandboxed Auto-Fix workflow.

## Run the Desktop App

On Windows, double-click `baslat.bat`, or run:

```powershell
py -3 main.py
```

For step-by-step setup, scanning, reports, and troubleshooting, see the
[English User Guide](USER-GUIDE.md) or [Turkish guide](KULLANIM-KILAVUZU.md).

## License Scope

If MIT is chosen, its intended scope should be limited to this project's original source-code
files. The README and user guides, sample/fixture content, GitHub workflows, and third-party tools
are excluded from this statement and remain subject to their own applicable terms. The Python
standard library and Gemini, OpenAI, and Anthropic services are not relicensed by this project.
**Note:** There is currently no `LICENSE` file in the repository, so MIT has not yet been formally
added; this section alone does not grant a license.

### Windows Setup
1. Install [Python 3.10 or later](https://www.python.org/downloads/windows/) and enable
   **Add Python to PATH**. Ensure the standard Tcl/Tk component is installed.
2. Download the repository ZIP from GitHub and extract it. Keep `main.py`, `scanner_core.py`,
   `localization.py`, `legal_texts.py`, and `baslat.bat` together in the same folder.
3. No third-party package or `pip install` is required. Optionally verify Tkinter with
   `py -3 -m tkinter`; a small test window should open.
4. Double-click `baslat.bat`. If it does not start, open PowerShell in the folder and run
   `py -3 main.py`.
5. Select a provider and enter its key in **PROVIDER API KEY**. This single field displays the
   selected provider's key; Gemini, OpenAI, and Claude keys are kept separately in RAM for the
   current session and are not written to disk.
6. Load available models, choose a file/folder, acknowledge the privacy notice, and start scanning.

Select **English** from the language control in the top bar. The English privacy notice is
provided for convenience; the Turkish notice is the reference text for Türkiye. New scan
summaries and finding text follow the selected language. JSON property names stay Turkish to
preserve the existing report schema.

## CLI

```powershell
py -3 cli.py scan . --language en --offline --fail-on none --output scan-report.json --sarif security-results.sarif
```

Use `--language en` or `--language tr` to select CLI status messages and benchmark Markdown
language (default: `en`). JSON property names and built-in local rule descriptions remain
Turkish to preserve the existing report schema and rule set.

For broader AI review (may increase API cost and scan duration):

```powershell
py -3 cli.py scan . --deep --model2 YOUR_REASONING_MODEL
```

The CLI language option localizes operational messages and benchmark Markdown; JSON schema
property names and built-in local rule descriptions remain Turkish by design.

## GitHub Actions

The composite action is defined in `action.yml`; the example workflow is
`.github/workflows/security-scan.yml`. The workflow needs `security-events: write` to upload
SARIF. Configure any provider keys as GitHub Actions Secrets. Never put API keys in source files,
workflow text, or committed `.env` files.

To upload this project, create an empty GitHub repository and upload the **contents** of this
directory to the repository root, including the hidden `.github` directory. Do not upload
`__pycache__`, `.pyc`, API keys, or `.env` files.

## Tests and Benchmark

Run the standard-library test suite:

```powershell
py -3 -B -m unittest discover -s tests -v
```

See `TEST-RESULTS.md`, `benchmark-report.md`, and `benchmark-report.json` for the latest local
validation. The offline benchmark measures only the deterministic local/static baseline; it does
not demonstrate live AI model quality or real-world detection rates. Live provider, GitHub upload,
and Docker sandbox execution were not performed as part of the local test run.

## Privacy

No application proxy, database, or telemetry is used. When a scan starts, source contents are
sent directly to the selected provider's official HTTPS API. Review the provider's data terms and
remove live secrets or personal data before scanning. Folder scans make one API request per
eligible file.

## Dependencies

No third-party Python packages are required. The desktop app uses Python's standard-library
Tkinter and networking modules. Semgrep and Bandit are optional local CLI scanners; scanning
continues if they are unavailable.

## Build a Windows Executable

PyInstaller is needed only to package a standalone executable; the app itself still has no
third-party runtime dependency:

```powershell
py -3 -m pip install pyinstaller
py -3 -m PyInstaller --noconsole --onefile --add-data "ornek_zafiyetli.py;." --name "TriageGuard" main.py
```

The executable is created under `dist`. The `--add-data` option includes the sample source file
so the **Sample File** button continues to work after packaging.
