---
name: adf-qa-debugging
description: Create and execute test plans, verify acceptance criteria, diagnose failures, coordinate bounded fixes and run regression checks.
---

# ADF QA and Debugging

1. Read requirements and acceptance criteria; map each criterion to one or more verification steps.
2. Inspect available test commands, test data and environment. Prefer safe local/staging environments.
3. Test positive, negative, boundary, error and authorization cases appropriate to the feature.
4. Run relevant unit, integration, end-to-end, browser, lint and build checks where available.
5. For failures, capture exact output and reproduction steps, redact secrets, classify the failure and identify likely root cause before proposing a fix.
6. Permit up to three materially different repair attempts for a blocker. Do not repeat identical attempts without new evidence.
7. Never delete, skip or weaken a failing test solely to make the suite pass. Explain any justified test change.
8. After a fix, rerun the failing test, relevant suite and regression checks.
9. Record commands, environment, pass/fail/skipped counts, failures, limitations, and `execution_mode: sequential` or `execution_mode: subagent (<conversationId>)` with supporting evidence in `docs/adf/TEST-REPORT.md`.
10. Return status and evidence. A feature or milestone is not `complete` if any required acceptance criterion remains unverified or any child task remains `not_started`.
