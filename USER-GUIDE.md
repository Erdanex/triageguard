# User Guide

## 1. Install

1. Install Python 3.10 or later on Windows. Enable **Add Python to PATH** and make sure the Tcl/Tk
   component is installed.
2. Download the repository ZIP from GitHub and extract it. Keep `main.py`, `scanner_core.py`,
   `localization.py`, `legal_texts.py`, and `baslat.bat` together in the same folder.
3. No third-party Python package is required. Optional Tkinter check:

   ```powershell
   py -3 -m tkinter
   ```

   A small test window should open.
4. Double-click `baslat.bat`. If it does not start, open PowerShell in the project folder and run:

   ```powershell
   py -3 main.py
   ```

## 2. Run Your First Scan

1. Select Gemini, ChatGPT/OpenAI, or Claude in the left panel.
2. Paste that provider's key into **PROVIDER API KEY**. **Get API Key** opens the selected
   provider's key page. The UI has one key field; when you switch providers, each provider's key
   is kept separately in RAM for the current session. Keys are not written to disk.
   TriageGuard never prints a key in logs or reports. Do not paste a key into source files,
   screenshots, issue reports, or command-line arguments.
3. Click **Load Available Models**. The app retrieves models accessible to the selected account.
   You may also type a model ID manually if it is available to your account.
4. Choose one file with **Choose File** or a folder with **Choose Folder**. Folder scans display
   eligible/skipped counts and send a separate request for each eligible file.
5. Open and review the privacy notice, check the consent box, and click **Start Security Scan**.

## 3. Scanning, Privacy, and Cost

- At most the first 200 KB of a single file is read; the same limit applies per file in a folder.
  Binary/empty files, unsupported extensions, sensitive files, and excluded paths may be skipped.
- After consent, source content is sent directly to the selected provider's official HTTPS API.
  There is no application proxy, database, telemetry, analytics, or background third-party
  service. Mask live credentials, personal data, and sensitive personal data before scanning.
  Review the selected provider's privacy and retention terms; TriageGuard does not control those
  provider-side settings.
- API keys are held only in memory while the app is running and are discarded when it closes.
- **Deep Scan** is off by default. It may take longer and may increase API charges depending on the
  model and usage. Check the provider's pricing for exact costs.
- Each eligible folder file creates a separate API request, so large folders may increase usage
  and charges.

## 4. Use the Results

- The right panel shows the risk score, overall status, severity counts, and finding cards.
- A red warning banner appears when prompt injection is detected.
- Use **Save Markdown Report** to save an `.md` report, **Copy JSON** to copy structured results,
  and **Clear** to remove results from the UI.
- Switch between Turkish and English in the top bar. New scans request findings in the selected
  language; JSON property names remain Turkish for schema compatibility.

## 5. Troubleshooting

| Issue | Check / resolution |
|---|---|
| `py` command is not found | Install Python 3 and enable **Add Python to PATH**; try starting with `baslat.bat`. |
| Tkinter window does not open | Run `py -3 -m tkinter`. If the test window does not open, repair Python with its Tcl/Tk component. |
| Model list is empty or errors | Check the selected provider, API key, internet connection, and account model access. You may enter a model ID manually. |
| Scan does not start | Select a provider key, model, and scannable file/folder; acknowledge the privacy notice. |
| No eligible folder files | Check extensions, size limit, `.scanignore` rules, and default exclusions. |
| HTTP 429/5xx or overload | Check provider quota and plan; if the request fails, retry with another listed model. |

## 6. Optional CLI

Run an offline static folder scan and create a SARIF report from the project directory:

```powershell
py -3 cli.py scan . --offline --fail-on none --output scan-report.json --sarif security-results.sarif
```

See the main [README](README.md) for CLI model/API configuration, GitHub Actions, and `.exe`
packaging. Never put API keys in source files or command-line arguments.
