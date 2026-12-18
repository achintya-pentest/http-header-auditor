---
name: adf-architecture-planning
description: Design a proportionate application architecture, technology stack, components, data model, APIs, integrations, deployment approach and threat model after requirements are scoped.
---

# ADF Architecture Planning

1. Read the approved project brief and requirements. Do not design against unapproved assumptions.
2. Inspect the current codebase and existing conventions before proposing a replacement architecture.
3. Recommend the simplest stack that meets requirements; explain trade-offs, operational burden and costs.
4. Define components and responsibilities, trust boundaries, data flows, API contracts and database entities/relationships.
5. Address authentication, authorization, tenant boundaries, secrets, validation, logging, privacy and backup needs as relevant.
6. Identify external services, rate limits, costs, failure modes and vendor lock-in.
7. Define development, test, staging and production environment boundaries.
8. Record decisions and alternatives in `docs/adf/ARCHITECTURE.md` and `DECISION-LOG.md`.
9. Create milestones and dependencies in `WORK-QUEUE.md`; identify risks in `RISK-REGISTER.md`.
10. Do not start implementation until the coordinator confirms architecture and acceptance criteria are sufficiently clear. Escalate material product/cost/security trade-offs.
