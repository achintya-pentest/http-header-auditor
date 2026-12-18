# Autonomous Development Framework (ADF) — Technical Specification v0.2.1

**Status:** v0.2 dry-run completed; v0.2.1 adds verified environment inventory and technology-stack selection rules.  
**Target environment:** Google Antigravity desktop 2.29.0, based on the user's supplied diagnostic audit.  
**Primary objective:** Enable a user to provide a sufficiently clear product brief and have Antigravity coordinate routine application planning, implementation, testing, debugging, security review, documentation and release preparation with minimal routine intervention.

## 1. Product vision

ADF is a reusable operating framework, not a standalone application and not a claim that multiple independent AI agents are always available. It standardizes how the main Antigravity agent plans and supervises software delivery.

ADF should reduce repetitive human coordination while preserving human control over product decisions, sensitive data, external side effects and production releases.

### Success criteria

- A new application can be taken from a brief to an evidence-backed release-readiness report using a repeatable process.
- Work is divided into milestones and testable vertical slices.
- Every implemented feature has relevant tests and acceptance evidence.
- Failures trigger root-cause investigation and bounded repair attempts.
- Security review is a distinct pass from implementation.
- Decisions, risks, tests and known limitations are documented.
- The user is interrupted for material decisions and high-impact actions, not routine file edits.
- The framework accurately reports platform limitations and never fabricates agent delegation or test results.

## 2. Compatibility and implementation model

The supplied Antigravity 2.29.0 diagnostic audit found no supported workspace custom-agent definition mechanism. Accordingly:

1. `AGENTS.md` supplies always-on coordinator instructions.
2. `.agents/skills/<skill-name>/SKILL.md` supplies recognized specialist playbooks with `name` and `description` frontmatter only.
3. Skills are not separate processes or independently selectable agents.
4. The main Antigravity agent remains the execution coordinator.
5. Native subagents may be used only if the current runtime actually exposes a supported invocation capability. Do not infer availability from old agent definition files.
6. If native subagents are unavailable, the main agent performs separate sequential role passes by activating the relevant Skill and maintaining explicit handoff records.

This is an intentional compatibility-first design. A future Antigravity release may add custom-agent registration; that must be verified from the installed documentation before changing this model.

## 3. Logical architecture

```text
                 USER / PRODUCT OWNER
                         |
                         v
              MAIN ANTIGRAVITY AGENT
                ADF PROJECT COORDINATOR
                         |
              AGENTS.md persistent rules
                         |
             +-----------+-----------+
             | Skill activation      |
             v                       v
       PROJECT INTAKE          ARCHITECTURE PLAN
             |                       |
             +-----------+-----------+
                         v
                 WORK QUEUE / PLAN
                         |
                         v
                  IMPLEMENTATION
                         |
                         v
                TEST + DEBUG CYCLE
                         |
                         v
                INDEPENDENT QA PASS
                         |
                         v
              INDEPENDENT SECURITY PASS
                         |
                         v
               RELEASE READINESS PASS
                         |
                         v
                DELIVERY / HANDOFF
```

If supported native subagents are available, independent work packages may be delegated. The logical roles and gates remain the same. If not, each role is a distinct pass performed by the main agent with its corresponding Skill instructions.

## 4. Role model and responsibility boundaries

### 4.1 Project Coordinator (main agent)

Owns end-to-end delivery. Maintains scope, work queue, milestones, dependencies, risks, decisions and user communication. Activates Skills, delegates only where supported, integrates outputs and decides whether acceptance evidence is sufficient.

### 4.2 Product Intake Specialist (Skill)

Converts the user's idea into target users, problem statement, journeys, MVP scope, constraints, assumptions, risks and measurable acceptance criteria. Does not implement code during intake.

### 4.3 System Architect (Skill)

Proposes architecture, technology stack, component boundaries, data model, API contracts, integration strategy, deployment approach and threat model. Records trade-offs and decisions. Does not silently expand scope.

### 4.4 Implementation Engineer (Skill)

Implements approved vertical slices, follows project conventions, adds tests, updates documentation and reports changed files. Avoids unrelated refactoring.

### 4.5 QA and Debugging Engineer (Skill)

Creates/runs test plans, validates acceptance criteria, investigates failures, checks regressions and reports evidence. Must not weaken tests simply to produce a pass.

### 4.6 Security Auditor (Skill)

Performs a separate review of authentication, authorization, input handling, secrets, data exposure, dependencies, logging and deployment configuration as relevant. Reports findings with severity, evidence and remediation guidance. Does not claim zero risk.

### 4.7 Release Manager (Skill)

Checks acceptance criteria, test evidence, security findings, known issues, environment configuration, migrations, backups, deployment instructions and rollback considerations. Production deployment still requires user approval.

## 5. Skill inventory and activation

| Skill | Activate when | Expected output |
|---|---|---|
| `adf-project-intake` | New app or unclear scope | Project brief, requirements, MVP exclusions, acceptance criteria |
| `adf-architecture-planning` | Scope is sufficiently clear | Architecture, data/API design, threat model, decision log, milestones |
| `adf-implementation` | A milestone/feature is approved | Working vertical slice, tests, change summary |
| `adf-qa-debugging` | Feature implementation or failure | Test results, defect analysis, regression evidence |
| `adf-security-review` | Before release and after material security changes | Security findings and remediation/verification status |
| `adf-release-readiness` | Candidate release | Release checklist, known issues, deployment/rollback plan |

The main agent should activate Skills as needed. Do not assume all Skills are loaded permanently or that activation spawns another model instance.

## 6. End-to-end SDLC

### Stage 0 — Workspace and project setup

- Confirm the correct project root and repository state.
- Inspect existing code before changing it.
- Detect the operating system, shell, installed runtimes, package managers, executable paths and relevant build/test tools using non-destructive commands.
- On Windows PowerShell, verify Python with `python --version` and/or `py --version`, Node.js with `node --version`, and npm with `npm.cmd --version`. If `npm` is blocked because PowerShell resolves `npm.ps1`, use `npm.cmd`; do not weaken execution policy merely to check npm.
- Treat a `python.exe` path under `Microsoft\WindowsApps` as a possible App Execution Alias, not proof that Python is installed. Confirm that the interpreter actually runs and identify its real executable path.
- Record the detected environment in `docs/adf/ENVIRONMENT.md`. Include versions, paths, commands tested, date and limitations. Recheck rather than trusting an old profile.
- Confirm no production credentials or unrelated data are in scope.

**Environment snapshot verified on 2026-11-08:** Windows PowerShell 5.1; Python 3.14.10; Node.js 26.13.0; npm 11.20.0 (verified through `npm.cmd`); Pester 3.4.0 was available during the first dry-run. These are machine-specific observations, not universal ADF prerequisites.

### Technology-stack selection

- Select technology based on approved requirements, existing project conventions, deployment target, integrations, ecosystem maturity, maintainability, security and available runtime compatibility.
- Inspect an existing repository before proposing a new stack; do not replace an established stack without a documented reason.
- Do not select Python or Node.js solely because they are installed. Verify that the project's required frameworks and dependencies support the detected versions (Python 3.14.10 and Node.js 26.13.0 in the last-verified snapshot).
- For a material decision, compare suitable options and record the rationale, trade-offs and assumptions in `ARCHITECTURE.md` and `DECISION-LOG.md`.
- If a required runtime is missing or incompatible, explain the blocker and propose a compatible alternative or request approval to install/change a runtime. Do not silently install or globally upgrade runtimes.
- Choose the simplest stack that meets requirements and can be built, tested and deployed in the intended environment.

### Stage 1 — Intake

- Identify user, problem, desired outcomes and key journeys.
- Separate Must/Should/Could requirements.
- Capture non-functional requirements: security, privacy, accessibility, performance, availability and maintainability where relevant.
- Identify external services, data sources, costs and dependencies.
- Resolve material ambiguity; record low-risk assumptions.
- Define observable acceptance criteria and MVP exclusions.

**Gate:** Do not begin implementation until the MVP scope and acceptance criteria are clear enough to test.

### Stage 2 — Architecture

- Propose the simplest suitable architecture and stack.
- Define frontend/backend boundaries, data model, APIs, integrations and deployment topology.
- Consider authentication, authorization, data classification, secrets, logging and threat scenarios.
- Record decisions, trade-offs and risks.
- Identify expensive, irreversible or externally visible operations.

**Gate:** User approval required for material product trade-offs, paid services, sensitive data handling or major scope changes. Routine technical choices within approved constraints can proceed autonomously and be documented.

### Stage 3 — Planning

- Break scope into milestones and dependency-aware tasks.
- Prefer vertical slices that include UI/API/data behavior and tests.
- Assign one owner per file/component where parallel work is used.
- Define acceptance checks, test commands and completion evidence for each task.
- Estimate complexity qualitatively; do not fabricate precision.

### Stage 4 — Implementation

For each task:
1. Inspect relevant code and conventions.
2. State a short implementation plan.
3. Make the smallest coherent change.
4. Add/update tests.
5. Run relevant checks.
6. Inspect the diff and ensure no unrelated changes.
7. Update the work queue and decision log.

Parallel work is allowed only for independent tasks with explicit file ownership. If subagents are unavailable, work sequentially.

### Stage 5 — QA and debugging

- Run unit, integration, end-to-end and browser checks as appropriate and available.
- Test positive, negative, boundary and authorization cases.
- Reproduce failures before changing code.
- Identify root cause and propose a targeted fix.
- Run the failing test, relevant suite and regression checks after repair.
- Maximum three materially different attempts per blocker; then document and escalate/continue safe independent work.

### Stage 6 — Security review

Perform a distinct review after implementation and before release. Check relevant risks such as:
- Authentication and session handling.
- Server-side authorization and tenant/data boundaries.
- Input validation, output encoding and injection risks.
- Secrets and sensitive data exposure.
- Dependency and supply-chain risks.
- Error messages, logs and information leakage.
- File uploads, external integrations and rate limiting where relevant.
- Secure configuration, transport and deployment settings.

Record finding, severity, affected component, evidence, impact, recommended remediation and verification status. A clean automated scan is not proof of security.

### Stage 7 — Release readiness

- Map every requirement to evidence and status.
- Confirm tests and security findings.
- Document known issues and limitations.
- Verify environment variables and `.env.example` without exposing secrets.
- Review migrations, backups and rollback approach.
- Prepare deployment instructions.
- Obtain explicit approval before production deployment or public release.

### Stage 8 — Handoff

Provide a concise summary and link/reference to detailed reports. Clearly state what is complete, what was tested, what remains unverified and what requires user action.

## 7. Delegation protocol

### When native subagents are available

Keep sequential execution as the default fallback. When `invoke_subagent` is exposed by the runtime, use it for bounded independent QA or Security verification passes after verifying the subagent type has the required tools (`read_file` and `run_command` for QA/test execution; do not delegate test execution to a read-only `research` subagent). Delegate with:
- Objective and context.
- Inputs and source-of-truth files.
- In-scope and out-of-scope files.
- Dependencies and assumptions.
- Acceptance criteria.
- Required evidence and response format.

Record `execution_mode: subagent (<conversationId>)` in `TEST-REPORT.md` or `SECURITY-REPORT.md`. Do not delegate two concurrent writers to the same files. The coordinator integrates and reviews all outputs.

### When native subagents are unavailable

The main agent performs the roles sequentially:
1. Activate the relevant Skill.
2. State the role being performed.
3. Complete its checklist and produce the expected artifact.
4. Record the handoff/status.
5. Switch to the next Skill for an independent review pass.

Do not describe this as multi-agent execution. It is single-agent, multi-role orchestration.

## 8. Error handling and resilience

- Classify failures: requirements, environment, dependency, code, data, integration, test or external service.
- Capture exact error output and reproduction steps, redacting secrets.
- Check recent changes and relevant logs.
- Attempt up to three distinct fixes, with tests after each.
- Do not repeat identical prompts/commands without new evidence.
- Continue independent tasks if safe; otherwise mark blocked.
- Record unresolved defects and their impact.

## 9. Security, permissions and approval matrix

| Activity | Default policy |
|---|---|
| Read/edit within designated project workspace | Autonomous |
| Create tests/docs and local fixtures | Autonomous |
| Run non-destructive local build/test commands | Autonomous |
| Install relevant ordinary dependencies | Autonomous if permitted; report additions |
| Access outside workspace or unrelated repositories | Approval required |
| Delete substantial data or destructive migration | Approval required |
| Use real customer/health/financial/private data | Explicit approval and safe handling required |
| Use secrets, tokens or private keys | Never expose in chat/logs; approval and secure secret handling required |
| Paid APIs, subscriptions or cloud resources | Approval and budget required |
| Send real communications or submit external forms | Approval required |
| Publish, change DNS or deploy to production | Approval required |
| Disable security controls or elevate privileges | Approval required; avoid unless essential |

The preferred setup is a dedicated project workspace with broad autonomy inside it, not unrestricted access to the user's entire machine.

## 10. Durable records and file conventions

Each application workspace should contain `docs/adf/` with:

- `PROJECT-BRIEF.md`
- `REQUIREMENTS.md`
- `ARCHITECTURE.md`
- `ENVIRONMENT.md`
- `WORK-QUEUE.md`
- `DECISION-LOG.md`
- `RISK-REGISTER.md`
- `TEST-REPORT.md`
- `SECURITY-REPORT.md`
- `RELEASE-REPORT.md`

Use templates in `templates/`. Append dated log/report entries where practical. Never overwrite the only copy of important user material.

## 11. Status definitions

- `not_started`: no work performed.
- `in_progress`: work underway; no completion claim.
- `complete`: acceptance criteria met with evidence.
- `partial`: some criteria met; remaining work listed.
- `blocked`: cannot proceed safely or technically without resolution.
- `failed`: attempted work did not meet criteria and no safe completion path was found.

## 12. Required reporting

### Milestone report

- Milestone and status.
- Work completed.
- Files changed.
- Tests/checks run and actual results.
- Acceptance criteria met/not met.
- Security findings or risks.
- Blockers/approvals needed.
- Next milestone.

### Final delivery report

- Product summary and delivered scope.
- Requirements-to-evidence matrix.
- Build/test commands and results.
- Security review summary and limitations.
- Known issues and unverified areas.
- Configuration/deployment instructions.
- Backup/rollback considerations.
- Explicitly identify any manual steps or approvals remaining.

## 13. Dry-run acceptance criteria

Before using ADF on a real application, complete a disposable sample dry-run that:
1. Confirms all six Skills are discovered.
2. Creates a tiny local sample feature in a dedicated test subfolder or disposable workspace.
3. Adds at least one automated test.
4. Runs the test and records actual output.
5. Performs a separate QA pass.
6. Performs a lightweight security pass appropriate to the sample.
7. Produces a report with evidence and limitations.
8. Does not call external services, use real credentials or touch production.

ADF v0.2.1 is considered operational only after this dry-run passes and the user reviews the report.
