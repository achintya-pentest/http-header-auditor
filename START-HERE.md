# ADF v0.2.1 — Start Here

## Before you begin

Open the **ADF_v0.2** directory itself as the Antigravity workspace. Do not open its parent directory or only the `docs` folder.

This version intentionally uses supported workspace Rules and Skills rather than unsupported custom-agent Markdown definitions.

## Kickoff prompt

Copy and paste the following into a new Antigravity conversation inside this workspace:

---

You are operating the Autonomous Development Framework (ADF) v0.2.1 in this workspace.

The workspace root is the **ADF_v0.2** directory. Ensure it is opened directly in Antigravity so that `AGENTS.md` and `.agents/skills/` are at the root of the session.

First, perform a read-only initialization check. Do not start building an application and do not modify files during this check.

1. Read `AGENTS.md`, `README.md`, and `docs/ADF-TECHNICAL-SPECIFICATION.md`.
2. Inspect `.agents/skills/` and confirm that each Skill has a `SKILL.md` with only the supported `name` and `description` frontmatter fields.
3. List the six ADF Skills and summarize when each should be activated.
4. Confirm that you understand the distinction between a Skill and an independent agent. Do not claim the Skills are separate running agents.
5. Inspect the tools actually exposed in this Antigravity session. State whether a supported subagent invocation capability is available. Do not invent tool names or assume custom specialist agents can be registered.
6. Explain how you will coordinate specialist stages if subagents are unavailable: use the corresponding Skills sequentially in the current main-agent context, maintaining separate review passes and handoff records.
7. Confirm the approval boundaries in `AGENTS.md`.
8. Inspect the current machine's runtimes and package managers. Verify Python (`python --version` and `py --version` where available), Node.js (`node --version`) and npm (`npm.cmd --version` in PowerShell). Distinguish Windows App Execution Aliases from real interpreters.
9. Compare detected tools against the last-verified snapshot in `AGENTS.md`; update the project environment record only with commands actually run.
10. Explain that installed runtimes do not dictate the app stack. Select a stack from requirements and check framework/dependency compatibility with the detected runtime versions.
11. Propose a safe dry-run using a tiny, disposable sample project inside this workspace. Do not execute the dry-run until I approve it.

Return an initialization report with: workspace detected, Skills discovered, tools/capabilities confirmed, runtime versions and paths, limitations, approval boundaries, and proposed dry-run. Make no file changes.

---

## After initialization

Review the report. If Skills are not discovered, ask the agent to diagnose the path and frontmatter without changing anything. If subagents are unavailable, proceed with sequential specialist passes; this is an expected supported fallback, not a fatal error.

Approve the dry-run only after reviewing its plan. The dry-run should create a tiny sample application or non-production artifact, implement one small feature, add a test, run the test, perform a separate QA review and produce a report. It must remain inside this workspace and must not use external services or production credentials.

## Starting a real application later

Create a new application workspace and copy the ADF operating files (`AGENTS.md`, `.agents/skills/`, relevant templates and technical specification) into it. Then provide a completed `PROJECT-BRIEF.md` or use the project-intake Skill to create one. Keep ADF framework files separate from the application's source code where possible.
