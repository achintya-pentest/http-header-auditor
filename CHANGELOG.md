# Changelog

## v0.3.0 — 2026-12-18

- Isolated ADF v0.3 in `ADF_v0.3/` with its own Git repository, seeded from the v0.2.1 baseline.
- Added missing `templates/REQUIREMENTS-TEMPLATE.md` and `templates/ARCHITECTURE-TEMPLATE.md` so all 10 canonical `docs/adf/` records have matching templates.
- Enforced one canonical file per `docs/adf/` record type in `AGENTS.md`, forbidding project-prefixed or synonym aliases.
- Added handoff consistency rules across `AGENTS.md`, `adf-qa-debugging/SKILL.md`, `adf-release-readiness/SKILL.md`, and report templates: milestones cannot be marked `complete` with `not_started` (or unfinished) child tasks, and `TEST-REPORT.md` / `SECURITY-REPORT.md` must declare `execution_mode: sequential` or `execution_mode: subagent (<conversationId>)`.
- Added a concise Git checkpoint and 3-attempt failure-recovery protocol (no auto-commit/auto-push) to `AGENTS.md`.
- Added a minimal runtime-adaptive `invoke_subagent` verification note to `AGENTS.md` and `docs/ADF-TECHNICAL-SPECIFICATION.md` while keeping sequential execution as the default fallback.
- Added read-only `scripts/Test-ADFFramework.ps1` self-check; verified passing with 0 failures.
- Documented the Pester 3.4.0 headless console-buffer `Access is denied (0x5)` limitation in `docs/COMPATIBILITY-NOTES.md`.

## v0.2.1 — 2026-11-08

- Added a requirements-led technology-stack selection policy.
- Added repeatable runtime/environment detection guidance.
- Recorded the user's last-verified Windows toolchain: PowerShell 5.1, Python 3.14.10, Node.js 26.13.0, npm 11.20.0 (`npm.cmd`), and Pester 3.4.0 observed during the first dry-run.
- Added a read-only PowerShell environment inventory script and environment profile template.
- Documented the PowerShell `npm.ps1` execution-policy issue and the `npm.cmd` workaround.
- Corrected a duplicated QA Skill row in the technical specification.

## v0.2

- Reworked the framework for the Antigravity desktop 2.29.0 capabilities established by the supplied diagnostic audit.
- Replaced unsupported custom-agent definitions with workspace instructions and six Skills.
