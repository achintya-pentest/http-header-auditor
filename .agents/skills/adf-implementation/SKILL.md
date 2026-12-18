---
name: adf-implementation
description: Implement an approved application milestone or feature as a small vertical slice, including code, tests, documentation and a reviewable change summary.
---

# ADF Implementation

1. Read the approved requirements, architecture, work queue and relevant decision-log entries.
2. Inspect the current code, tests and project conventions before editing.
3. Confirm task scope, dependencies, acceptance criteria and file ownership. Avoid overlapping concurrent writes.
4. State a short implementation plan, then make the smallest coherent change that satisfies the task.
5. Add or update automated tests alongside the feature. Include validation and error states.
6. Use only project-approved dependencies and configuration. Never hard-code secrets; update `.env.example` and ignore real `.env` files.
7. Run available formatting, lint, build and focused test commands. Report actual output; do not claim checks that were not run.
8. Inspect the diff for unrelated edits, accidental secrets, debug code and weakened tests.
9. Update the work queue and relevant technical documentation.
10. Return status, files changed, commands/checks, evidence, known limitations and recommended next step.
