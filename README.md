# TriageGuard — Local AI Code Security Scanner

Türkçe: [README.tr.md](README.tr.md).

TriageGuard is a dependency-free, open-source Python security scanner that runs classic local checks
and can send selected source code directly to a user-chosen LLM API for deeper review.

## Quick Start

1. Install Python 3.10+ with Tkinter/Tcl.
2. Clone or download this repository, open a terminal in the repository root, and run:

```powershell
py -3 main.py
```

3. Choose Gemini, OpenAI, or Anthropic, paste a key you created in that provider's account, choose a
   model and source file/folder, accept the privacy notice, then start the scan.

For a runnable offline CLI check (no API key or AI request):

```powershell
py -3 cli.py scan . --offline --language en --fail-on none
```

The desktop app and CLI do not install third-party Python packages. API keys are entered locally;
they are not bundled with the repository or written to disk by TriageGuard.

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

## Privacy and Data Flow

- TriageGuard has no application proxy, database, telemetry, analytics, or background third-party
  service. Local checks run on your computer.
- API keys are kept only in process memory by the desktop app and are not written to TriageGuard
  logs or reports. The app sends source text directly to the official HTTPS API selected by the user;
  the provider receives that request under its own account, retention, and privacy terms.
- Scan input is not sent to TriageGuard's developers. For AI-assisted scans, selected source text
  leaves your computer and goes to the chosen provider. Remove live credentials and personal data
  before scanning, and review [Google's privacy terms](https://policies.google.com/privacy),
  [OpenAI's privacy policy](https://openai.com/privacy/), and
  [Anthropic's privacy policy](https://www.anthropic.com/privacy) as applicable.
- Folder scans create a separate API request for each eligible file. TriageGuard does not claim
  provider-side deletion, retention, training, or regional-processing behavior; verify those
  settings directly with the provider.

### `.env` and API Key Configuration

The desktop app does not read a `.env` file automatically. It asks for the selected provider key
in memory. The CLI also reads API keys from process environment variables, for example:

```powershell
$env:AI_SECURITY_MODEL1_API_KEY = "<provider-key>"
$env:AI_SECURITY_MODEL1_PROVIDER = "openai"
$env:AI_SECURITY_MODEL1 = "<model-id>"
py -3 cli.py scan . --language en --fail-on none
```

If you choose to keep a local `.env` for your own shell tooling, it is not loaded by TriageGuard.
Use a trusted shell method to export variables, keep the real `.env` untracked, and never commit
keys. `.env.example` may contain variable names and placeholder values only; it must not contain a
real API key.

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
