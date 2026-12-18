# Legacy ADF v0.1 Agent Definitions — Reference Only

The original v0.1 package contained five Markdown files under `.agents/agents/` with custom-agent frontmatter such as `mainAgent`, `subagent`, `model`, `commandExecutionPolicy` and `tools`.

The user's Antigravity desktop 2.29.0 diagnostic audit reported that this directory and schema are not part of the supported customization discovery contract. These files are therefore **not executable configuration** in the target environment.

The original design intent is preserved in:
- `AGENTS.md` — Project Coordinator behavior.
- `.agents/skills/` — specialist role playbooks.
- `docs/ROLE-MATRIX.md` — responsibilities and authority.
- `docs/ADF-TECHNICAL-SPECIFICATION.md` — orchestration and SDLC.

Do not copy the old `.agents/agents/` files into an active workspace expecting Antigravity 2.29.0 to load them. Keep the v0.1 ZIP separately if historical comparison is needed.
