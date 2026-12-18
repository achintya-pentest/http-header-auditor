---
name: adf-release-readiness
description: Assess whether an application is ready for handoff or release by checking scope, acceptance evidence, tests, security findings, configuration, migration, deployment and rollback requirements.
---

# ADF Release Readiness

1. Read the approved requirements, architecture, work queue, test report, security report and known-issue list.
2. Map every Must Have acceptance criterion to evidence and mark it met, unmet or unverified.
3. Confirm build/test results and disclose skipped checks, environment limitations and flaky tests.
4. Review unresolved security findings and decide whether they block release under the approved risk policy; never silently waive them.
5. Check environment variables, secret handling, `.env.example`, dependency versions and production/test separation.
6. Review database migrations, backups, data compatibility and rollback/recovery instructions.
7. Prepare deployment and operational instructions. Do not deploy, publish, change DNS or incur costs without explicit user approval.
8. Verify work-queue integrity: a milestone cannot be marked `complete` if any child task is `not_started` (or `in_progress`/`blocked`/`failed`/`partial`), and confirm `TEST-REPORT.md` and `SECURITY-REPORT.md` each declare `execution_mode: sequential` or `execution_mode: subagent (<conversationId>)` with evidence.
9. Record known issues, monitoring needs, support notes and manual steps.
10. Produce `docs/adf/RELEASE-REPORT.md` using the template.
11. Recommend `ready`, `ready_with_known_issues`, `not_ready` or `blocked`, with evidence and rationale.
