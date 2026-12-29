# Documentation

**Autonomic Cloud Deception: Developing an AI-Driven Honeynet for Proactive Threat Mitigation on Microsoft Azure**
B.Sc. Computer Science thesis

## Start here

| Document | What it covers |
|---|---|
| [README](../README.md) | How the system works, evaluation results, and the runbook to deploy, test and destroy it |
| [Scenario specification](scenario_spec.md) | Scenario, requirements, evaluation runs and acceptance criteria |
| [Status](../STATUS.md) | State of each component, next steps and known limitations |
| [Changelog](../CHANGELOG.md) | What changed in each version |

## Thesis chapters

| Chapter | State |
|---|---|
| [1. Introduction](01_introduction.md) | To be written |
| [2. Related work](02_related_work.md) | To be written |
| [3. System design](03_system_design.md) | Draft of November 2026. It is older than the built system and will be revised; the README describes the current design |
| [4. Implementation](04_implementation.md) | To be written |
| [5. Evaluation](05_evaluation.md) | To be written |
| [6. Conclusion](06_conclusion.md) | To be written |

## The system in brief

- **Goal:** detect attackers with decoys and block them, on the decoys and on the real server, without human action.
- **Control loop:** MAPE-K (Monitor, Analyze, Plan, Execute over shared Knowledge), built from Log Analytics, Microsoft Sentinel, Logic Apps and network security groups.
- **Two paths to a block:** a fast path from a sensor on the SSH decoy, and a path through Sentinel that covers every decoy.
- **AI:** a hosted language model judges the overall threat posture, under guardrails. It never decides whom to block.
- **Identity:** managed identities with narrow roles; no secrets on the decoys.
- **Infrastructure as code:** everything is deployed and removed with Terraform.

The code is in `infra/` (honeynet) and `attacker/` (attack harness). The [README](../README.md#repository-layout) explains the layout.
