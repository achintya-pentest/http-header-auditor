# http-header-auditor

ADF is a reusable, documentation-led operating framework for coordinating AI-assisted application development in Google Antigravity.

## Important compatibility note

This release is designed around the capabilities confirmed in the user's Antigravity desktop **2.29.0 diagnostic audit**. That audit found support for workspace rules (`AGENTS.md`), Skills (`.agents/skills/<name>/SKILL.md`), Plugins, Hooks and MCP configuration, but **did not find a supported workspace custom-agent definition/discovery mechanism**. Therefore this package does not pretend to register five independent custom agents.

ADF uses:

* `AGENTS.md` as the always-on Project Coordinator instruction layer.
* Six valid Skills as reusable specialist playbooks.
* The platform's built-in subagent capability only if it is actually available in the current runtime.
* Sequential role-based execution as the guaranteed fallback when custom specialist agents cannot be registered or invoked.

Skills are not independent agents. They are reusable instructions activated by the main agent. The framework preserves role separation in process and records even if one underlying agent performs multiple roles.

## Quick start

1. Extract this folder.
2. Open the **ADF\_v0.2** folder itself as the Antigravity workspace — this is the actual workspace root. `AGENTS.md` and `.agents/skills/` must be at the root of the session. Do not open the parent `ADF\_v0.2\_Starter\_Pack` directory.
3. Start a new conversation in that workspace.
4. Use the kickoff prompt in `START-HERE.md`.
5. Ask the agent to validate discovered Skills and read `AGENTS.md` before making changes.
6. Run the included dry-run before using ADF on a real application.

## Package layout

```text
ADF\_v0.2/
├── AGENTS.md
├── README.md
├── START-HERE.md
├── .agents/
│   └── skills/
│       ├── adf-project-intake/SKILL.md
│       ├── adf-architecture-planning/SKILL.md
│       ├── adf-implementation/SKILL.md
│       ├── adf-qa-debugging/SKILL.md
│       ├── adf-security-review/SKILL.md
│       └── adf-release-readiness/SKILL.md
├── docs/
│   ├── ADF-TECHNICAL-SPECIFICATION.md
│   ├── ROLE-MATRIX.md
│   ├── COMPATIBILITY-NOTES.md
│   └── reference/LEGACY-AGENT-DESIGN.md
└── templates/
```

## Verified development environment snapshot (2026-11-08)

The user's Windows environment was verified with Python 3.14.10 (`python --version`), Node.js 26.13.0 (`node --version`) and npm 11.20.0 (`npm.cmd --version`). PowerShell 5.1 is the active shell. Pester 3.4.0 was available during the first dry-run. These are observations, not required versions; ADF must re-detect tools per project and verify framework/dependency compatibility before selecting a stack. In PowerShell, use `npm.cmd` if the `npm.ps1` wrapper is blocked by execution policy.

## Operating model

The main Antigravity agent acts as Project Coordinator. It activates the relevant Skill for each stage. If a built-in subagent tool is available, it may delegate independent tasks; otherwise, it performs the roles sequentially using the same documented handoff contracts. It must never claim that a custom specialist agent was spawned unless the platform confirms that it happened.

## Versioning

* v0.1: Initial design based on unsupported custom agent definition files.
* v0.2: Reworked for Antigravity desktop 2.29.0 according to the supplied diagnostic audit and passed a local calculator dry-run.
* v0.2.1: Added verified runtime inventory, environment detection rules, PowerShell npm guidance and requirements-led technology-stack selection.

See `docs/ADF-TECHNICAL-SPECIFICATION.md` for the full operating model.

\---

## Application: `http-header-auditor` (v1.0.0)

Local-first Python CLI tool that audits HTTP security headers, `Set-Cookie` flags, basic TLS/redirect posture, and a fixed allowlist of safe passive paths (`robots.txt`, `.well-known/security.txt`, `.env`, `.git/HEAD`).

### Usage (Python 3.14.10, zero external dependencies)

```powershell
$env:PYTHONPATH = "src"
C:\\Users\\hpo\\AppData\\Local\\Programs\\Python\\Python314\\python.exe -m http\_header\_auditor --url http://127.0.0.1:8000 --format md
C:\\Users\\hpo\\AppData\\Local\\Programs\\Python\\Python314\\python.exe -m http\_header\_auditor --file targets.txt --format json --output report.json
```

### Offline Test Suite

```powershell
C:\\Users\\hpo\\AppData\\Local\\Programs\\Python\\Python314\\python.exe -m unittest discover -s tests -t . -v
```

### Security \& Scope Note (`SEC-02`)

* **Authorized local/lab CLI use:** By design, `http-header-auditor` permits loopback (`127.0.0.1`, `localhost`) and private network addresses so developers can audit local servers and run offline `http.server` tests. Only run against authorized targets.
* **Guardrails:** Enforces `http`/`https`-only scheme validation on initial URLs and every redirect hop (`DEC-03`), rejects embedded URL credentials (`user:pass@host`), caps response reads at 64 KiB (`DEC-04`), enforces finite `--timeout` and `--max-redirects`, and redacts `.env`/`.git/HEAD` body contents from reports.

### v1.1.0 Additions

* **Deeper Header \& TLS Checks:** Parses CSP directives (`unsafe-inline`, `unsafe-eval`, `\*`, missing `default-src`/`object-src`, first-directive-wins), HSTS (`max-age < 31536000`, `includeSubDomains`, `preload`), credentialed wildcard CORS (`ACAO: \*` + `ACAC: true`), info-disclosure headers (`Server` with version, `X-Powered-By`, `X-AspNet-Version`, `Via`), and rich TLS metadata (protocol, cipher, expiry warning, issuer, SANs).
* **CI \& SSRF Flags:**

  * `--fail-on {high,medium,low}`: exits `1` when any finding meets/exceeds the threshold (`0` otherwise; `2` on invalid CLI args). Note (`SEC-08`): non-TLS target errors (`status="error"`, e.g. connection/timeout failures with 0 findings) do not trigger `--fail-on`.
  * `--no-private-ips`: opt-in SSRF guard blocking loopback, private, link-local, multicast, reserved, and unspecified IPs (including IPv4-mapped IPv6) on initial targets, redirect hops, and passive probes, with validated-IP socket pinning (`SEC-05`).

### v1.2.0 Additions

* **Batch Concurrency \& Rate Limiting:**

  * `--workers N`: runs batch `--file` targets concurrently via `concurrent.futures.ThreadPoolExecutor` (`1 <= N <= 64`, default `1`) while preserving deterministic input URL ordering.
  * `--delay SECONDS`: spaces target request starts using a thread-safe monotonic rate limiter (`>= 0`, finite, default `0.0`). Note (`SEC-12`): `--delay` spaces target start times rather than intra-target redirect hops or passive path probes.
* **Baseline Diffing:**

  * `--diff BASELINE\_JSON`: compares current findings against a previous `--format json` report (10 MiB max size) using multiset matching on `(check\_id, title, severity)` per `target\_url`, outputting `new`, `resolved`, and `unchanged` findings in both `--format md` and `--format json`.

### v1.3.0 Additions

* **Single-File HTML Export (`--format html`):** Produces a self-contained HTML5 report with inline CSS, zero `<script>` tags or external assets, a strict `<meta http-equiv="Content-Security-Policy">` header, and `html.escape(..., quote=True)` escaping across all dynamic fields (including `--diff`).
* **SARIF v2.1.0 Export (`--format sarif`):** Outputs valid SARIF 2.1.0 JSON for CI / GitHub Code Scanning (`High` → `error`, `Medium` → `warning`, `Low`/`Info` → `note`). Note (`SEC-13`): `tool.driver.rules` takes metadata from the first-seen finding per `check\_id`, while each `result` retains its individual `level`.
* **Passive `OPTIONS` Method Check:** Sends a read-only `OPTIONS` request to `final\_url` using existing client guardrails (`timeout`, `--no-private-ips` IP pinning, `405`/`501` safe handling) and inspects the `Allow` header (`TRACE` → `Medium`, `PUT`/`DELETE` → `Low`). Note (`SEC-14`): probes `final\_url` once without following redirects.

