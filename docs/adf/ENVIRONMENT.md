# Environment Profile

- Project: HTTP Security Header & Recon Auditor (`http-header-auditor`)
- Date/time checked: 2026-12-18 21:41:51 +05:30
- OS/version: Microsoft Windows NT 10.0.26300.0
- Shell/version: Windows PowerShell (sandboxed session)
- Workspace root: `c:\Users\hpo\Downloads\ADF_v0.2_Starter_Pack\http-header-auditor`

## Runtimes and package managers

| Tool | Version command | Result | Executable path | Compatibility notes |
|---|---|---|---|---|
| Python | `python --version` | `Python 3.14.10` | `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe` | Verified real runtime. Note: `C:\Users\hpo\AppData\Local\Microsoft\WindowsApps\python.exe` is an App Execution Alias (do not use); `py.exe` at `C:\Users\hpo\AppData\Local\Programs\Python\Launcher\py.exe` reports `No installed Python found!`. |
| Node.js | `node --version` | `v26.13.0` | `C:\Program Files\nodejs\node.exe` | Verified, not required for this Python CLI project. |
| npm | `npm.cmd --version` | `11.20.0` | `C:\Program Files\nodejs\npm.cmd` | Verified, not required for this Python CLI project. |
| Git | `git --version` | `git version 2.56.0.windows.4` | `C:\Program Files\Git\cmd\git.exe` | Verified; repo initialized with untracked starter pack files. |

## Build/test tools

| Tool | Version | Availability / notes |
|---|---|---|
| `unittest` (Python stdlib) | Bundled with Python 3.14.10 | Available via `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe -m unittest` |
| `http.server` (Python stdlib) | Bundled with Python 3.14.10 | Available for offline mock HTTP server tests |
| `scripts/Test-ADFFramework.ps1` | ADF v0.3 | Passed with 0 failure(s) on 2026-12-18 |

## Selected stack

- Proposed stack: Python 3.14.10 using standard library only (`argparse`, `http.client`, `urllib.parse`, `ssl`, `json`, `unittest`, `http.server`).
- Why it meets requirements: Local-first CLI with zero external dependencies, full control over HTTP redirects, timeouts, `Set-Cookie` multi-header parsing, TLS error handling, and offline `http.server` testing.
- Alternatives considered: Python + `requests`/`httpx` + `pytest` (adds third-party dependency installation and Python 3.14 wheel/compatibility surface without providing needed functionality beyond stdlib for a small passive auditor).
- Runtime/framework compatibility checked: Python 3.14.10 verified directly via `C:\Users\hpo\AppData\Local\Programs\Python\Python314\python.exe`.
- Missing tools or blockers: None.
- Approval required: Intake & architecture gate approval from user before implementation.
