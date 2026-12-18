# Antigravity Compatibility Notes — ADF v0.2

## Basis

These notes are based on the seven-page `ADF Agent Configuration — Diagnostic Audit Report` generated in the user's Antigravity desktop 2.29.0 environment on 2026-11-08 and supplied for this revision. They are environment-specific findings, not a promise about every Antigravity release or account.

## Findings from the supplied audit

- The workspace contained five Markdown files under `.agents/agents/` and six Skill folders under `.agents/skills/`.
- The audit reported the six Skills as correctly formatted and in a recognized discovery path.
- The audit reported supported customization categories as Rules, Skills, Plugins, Hooks and MCP Servers.
- The audit found no documented workspace custom-agent definition type or `.agents/agents/` discovery path in desktop 2.29.0.
- It found fields such as `mainAgent`, `subagent`, `model`, `commandExecutionPolicy` and `tools` unsupported as custom-agent frontmatter in that customization system.
- It found several tool names in the legacy role files did not match the desktop tool API.

## Design decision for v0.2

ADF therefore does not use `.agents/agents/` as executable configuration. The coordinator is the main Antigravity agent instructed by `AGENTS.md`; specialist roles are implemented as Skills. Skills provide procedures and role-specific checklists, not independent agent processes.

The main agent may use platform-native subagents only if the current session exposes and documents a supported invocation mechanism. If not, it must execute the specialist passes sequentially and label them honestly as role-based passes, not spawned agents.

## Revalidation on upgrades

After an Antigravity upgrade, ask the agent to inspect the installed customization guide and actual exposed tools. Do not migrate to custom-agent files unless the installed version documents a discovery path, schema and invocation mechanism. Update this document with observed version and evidence.


## Runtime environment verified on 2026-11-08

After the first dry-run, the user installed and verified the following on their Windows machine from Antigravity's integrated PowerShell terminal:

| Component | Verified version | Verification |
|---|---:|---|
| Windows PowerShell | 5.1 | PowerShell terminal banner / dry-run environment |
| Python | 3.14.10 | `python --version` |
| Node.js | 26.13.0 | `node --version` |
| npm | 11.20.0 | `npm.cmd --version` |
| Pester | 3.4.0 | Available during first dry-run |

The initial Python/Node checks failed before installation. After successful winget installation, the already-open Antigravity terminal did not immediately recognize the updated PATH; a full Antigravity restart refreshed it. PowerShell blocked the `npm.ps1` wrapper under the current execution policy, while `npm.cmd --version` succeeded. Do not recommend changing execution policy just to invoke npm.

This is a last-verified user-machine snapshot, not a hard-coded prerequisite or guarantee. ADF must re-detect tools in every new project and check package/framework compatibility before choosing a stack. The installed Python/Node versions alone do not establish that every framework or dependency supports them.

## Pester 3.4.0 in headless / non-interactive hosts

In headless or non-interactive PowerShell hosts without an attached Win32 console buffer (such as agentic `run_command` sandboxes), Pester 3.4.0 (`It.ps1:244`) fails with `Win32 internal error "Access is denied" 0x5 occurred while reading the console output buffer` (followed by a `ConvertTo-FailureLines` parameter binding error in `PesterState.ps1:409`). This is a Pester 3.4.0 / host-console limitation rather than a defect in `_dry-run/sample-calculator/Calculator.ps1` or `Calculator.Tests.ps1`; run `Run-Tests.ps1` in an interactive Windows PowerShell session when verifying Pester 3.4.0 output.
