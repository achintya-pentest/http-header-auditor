# ADF Role Matrix v0.2

| Logical role | Implemented as | Accountable for | Can approve |
|---|---|---|---|
| Project Coordinator | Main Antigravity agent + `AGENTS.md` | SDLC, scope tracking, delegation, integration, reporting | Routine in-scope reversible work only |
| Product Intake | `adf-project-intake` Skill | Brief, requirements, MVP and acceptance criteria | No product scope changes |
| System Architect | `adf-architecture-planning` Skill | Architecture, data/API design, threat model, decisions | No material product/cost decisions without user |
| Implementation Engineer | `adf-implementation` Skill | Code, tests and feature documentation | No production release |
| QA Engineer | `adf-qa-debugging` Skill | Test plan, defect diagnosis, regression evidence | Cannot waive acceptance criteria unilaterally |
| Security Auditor | `adf-security-review` Skill | Independent security assessment | Cannot certify zero risk |
| Release Manager | `adf-release-readiness` Skill | Release checklist, known issues, deployment/rollback plan | Production deployment requires user approval |

## Execution note

These are logical responsibilities, not five separately registered custom agents. In the Antigravity 2.29.0 environment described by the supplied diagnostic report, ADF uses one main agent and Skills as role playbooks. Native subagents may be used only if the runtime confirms a supported invocation mechanism. Otherwise, the main agent performs separate sequential role passes.
