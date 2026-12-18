---
name: adf-security-review
description: Perform a distinct application security review covering architecture, authentication, authorization, input handling, secrets, dependencies, data exposure and deployment risks.
---

# ADF Security Review

1. Read the approved architecture, data classification, requirements and changed-code summary.
2. Review trust boundaries, authentication/session handling and server-side authorization. Check tenant/object-level access where relevant.
3. Inspect input validation, output encoding, injection risks, file uploads, deserialization and external integrations as applicable.
4. Check secrets management, environment configuration, logging, error messages and sensitive data exposure.
5. Review dependencies and available static/dependency security checks. Run only safe, authorized checks.
6. Consider rate limiting, abuse controls, CSRF/CORS, transport security, backup/retention and deployment configuration where relevant.
7. Do not perform intrusive testing against systems without explicit authorization and scope. Never use real customer data for convenience.
8. Report each finding with severity, affected component, evidence, impact, recommended remediation and verification status.
9. Distinguish automated scan results from manual review and untested areas. Never claim zero vulnerabilities or perfect security.
10. Save the assessment to `docs/adf/SECURITY-REPORT.md`. Re-review material fixes independently where possible.
