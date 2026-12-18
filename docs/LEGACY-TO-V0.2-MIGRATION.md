# ADF v0.1 → v0.2 Migration Map

| v0.1 component | v0.2 destination | Action |
|---|---|---|
| `adf-project-coordinator.md` | `AGENTS.md` + technical specification | Coordinator behavior moved into always-on workspace instructions |
| `adf-system-architect.md` | `adf-architecture-planning` Skill | Converted into a supported Skill playbook |
| `adf-implementation-engineer.md` | `adf-implementation` Skill | Converted into a supported Skill playbook |
| `adf-qa-engineer.md` | `adf-qa-debugging` Skill | Converted into a supported Skill playbook |
| `adf-security-auditor.md` | `adf-security-review` Skill | Converted into a supported Skill playbook |
| Existing six Skills | Revised six-Skill set | Consolidated and rewritten to match supported Skill frontmatter |
| Legacy custom-agent frontmatter/tool arrays | Removed from executable configuration | Retained only as historical reference in the old v0.1 package; not copied into active v0.2 |

The Release Manager responsibility is added as a Skill because release readiness is a distinct SDLC gate.
