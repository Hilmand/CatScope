# CatScope

**A local-first Windows PE and COM metadata catalog.** CatScope lets you search a bundled historical archive in a browser served only from your own computer. It does not require an account, cloud service, database, Node.js, or third-party Python packages.

<img width="1775" height="857" alt="image" src="https://github.com/user-attachments/assets/15447cd2-229d-4bd6-9c70-5e09c0f46f01" />



> **Snapshot age matters:** the bundled executable, DLL, and COM records were collected in January 2021. Signature and VirusTotal fields are historical observations, not current trust or malware verdicts. Verify files with current tools before acting on a security decision.

## Run the local catalog

Requirements: Python 3.9 or newer. The viewer uses Python's standard library and works on Windows, macOS, and Linux.

1. Extract the complete CatScope folder; keep the `output` directory beside `app.py`.
2. Start CatScope:
   - **Windows:** double-click `start-catscope.bat` (or run it from PowerShell / Command Prompt).
   - **macOS / Linux:** run `./start-catscope.sh` from this folder. If needed: `chmod +x start-catscope.sh`.
   - **Any platform:** run `python3 app.py` (Windows may use `py -3 app.py`).
3. Open `http://127.0.0.1:8765/` if your browser does not open automatically.
4. Press **Ctrl+C** in the terminal to stop the server.

The local server binds to `127.0.0.1` only. Catalog records are read from the archives on this computer; no telemetry or external API calls are made by the viewer. The UI supports PE executable, DLL, and COM searches, signature-state filtering, paginated results, record details, hash copying, and CSV export of matching records.

## Included data

The viewer reads the CSV / JSON ZIP files under `output/`. The larger JSON snapshots are available for download but are not loaded by the UI. Original archive members and the underlying records are retained unchanged for data integrity and provenance; the downloaded archive filenames use the CatScope brand.

| Dataset | Viewer archive | Snapshot |
| --- | --- | --- |
| PE executable metadata | `output/catscope-executables.csv.zip` | January 2021 |
| DLL metadata | `output/catscope-dlls.csv.zip` | January 2021 |
| COM registrations | `output/catscope-com-objects.json.zip` | January 2021 |
| Full JSON exports | `output/catscope-*.json.zip` | January 2021 |
| Deprecated exports | `output/deprecated/` | Legacy snapshots; not used by the viewer |

## Collector scripts

The PowerShell collection tools are in `script/`. They were inherited and adapted from the upstream xCyclopedia repository; the old collector behavior has **not** been rewritten as part of the CatScope UI modernization. The legacy `Get-CatScope.ps1` file invokes its collector with default paths when run, so inspect its parameters and source before starting it. Review all scripts and test them in a disposable Windows virtual machine before collecting data.

In particular, the executable collector can launch scanned programs when execution mode is enabled; running unknown binaries can destabilize a system or cause unwanted behavior. The COM collector's `-create_instance` option is explicitly unsafe and can destabilize or crash Windows. Keep those options disabled unless you fully understand and accept the risk. The optional Sigcheck/VirusTotal feature is subject to VirusTotal's terms of service; the legacy code does not submit samples by default.


## Project layout

```text
CatScope/
├── app.py                 # loopback-only local server and catalogue API
├── app/static/            # offline UI, styles and brand mark
├── output/                # bundled historical data archives
├── script/                # adapted PowerShell collectors and helper modules
├── start-catscope.bat     # Windows launcher
├── start-catscope.sh      # macOS/Linux launcher
├── LICENSE                # original MIT notice
└── README.md
```

## Troubleshooting

- **Python not found:** install Python 3.9+ and ensure it is on your PATH, then use `py -3 app.py` on Windows or `python3 app.py` on macOS/Linux.
- **Port already in use:** run `python3 app.py --port 8766`, then open `http://127.0.0.1:8766/`.
- **Catalogue unavailable:** re-extract the complete archive and confirm the named ZIP files remain inside `output/`.
- **Browser did not open:** navigate manually to the loopback URL printed in the terminal. The process must stay running while using the catalog.

## Changelog

- **2.0.0** — CatScope rebrand, new offline/local browser interface, local search API, clearer dataset provenance and safety messaging. Bundled source data remains the January 2021 snapshot.
