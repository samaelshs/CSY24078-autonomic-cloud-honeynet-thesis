# Project Status

**Last updated:** 30 December 2026
**Current phase:** Evaluation complete, preparing the software demo
**Evaluated version:** `v0.9.0`

---

## Component health

| Component | What it covers | Status | Notes |
| :--- | :--- | :---: | :--- |
| **Scenario specification** | Requirements, runs, acceptance criteria | 🟢 Complete | Version 1.3, fixed before the evaluation |
| **Infrastructure** | Network, decoys, prod, remote state | 🟢 Complete | Deployed and destroyed from an empty state without manual repair |
| **Decoy realism** | Ubuntu persona for the SSH decoy | 🟢 Complete | 53 of 53 trace checks passed; SSH algorithm lists still differ from a real server |
| **Telemetry** | Azure Monitor Agent, Log Analytics, flow logs | 🟢 Complete | Rows arrived in 66 to 128 s during the evaluation |
| **Detection** | Sentinel rules for decoy contact and SSH brute force | 🟢 Complete | Both raised in all 10 Sentinel-path runs |
| **Response** | Containment, expiry and fast-path Logic Apps | 🟢 Complete | Median time to block: 4.9 s (fast path), 306 s (Sentinel path) |
| **Threat posture** | Thresholds and AI model with guardrails | 🟢 Complete | Fallback tested before the evaluation, not triggered during it |
| **Attack harness** | Attacker VM and scripted runs | 🟢 Complete | Every scripted contact and login matched in the logs |
| **Workbook** | Overview of attacks, blocks and posture | 🟢 Complete | First version, added after `v0.9.0`; it only reads data |
| **Evaluation** | Runs E1 to E7 | 🟢 Complete | All 14 acceptance criteria passed (28 and 29 December 2026) |
| **Software demo** | Slides, live run, backup video | ⚪ Not started | |
| **Thesis chapters** | `docs/01` to `docs/06` | 🟡 In progress | System design has a draft; the other chapters are still to be written |

_Legend: 🟢 Complete | 🟡 In progress | 🔴 Blocked | ⚪ Not started_

Nothing is deployed at the moment. The results are summarised in the [README](README.md#evaluation-results).

---

## Next steps

1. [x] Run the evaluation and check it against the acceptance criteria.
2. [x] Update the README with a runbook and the results.
3. [ ] Tag `v1.0.0`.
4. [ ] Prepare the software demo: backup video, slides, rehearsal.
5. [ ] Write the remaining thesis chapters.

Optional:

- [ ] Test a model timeout on a live deployment.
- [ ] Hide the leftover `needrestart` processes on the SSH decoy.

---

## Known limitations

- A block stops new connections only; an open connection continues until it closes.
- The fast path covers the SSH decoy only. The HTTP and MySQL decoys rely on the Sentinel path.
- Containment is by IPv4 address, so an attacker who changes address counts as a new source.
- There is no dry-run mode for containment.
- The evaluation used one attacker address and known sources only, over about one day.

Out of scope: lateral movement, Windows decoys, high-interaction decoys, a firewall appliance, and exposure to the open internet. A custom Python daemon was considered and not built, because Sentinel and Logic Apps do its work.

---

## Technical constraints

- **Allowed regions (Azure Policy):** `germanywestcentral`, `belgiumcentral`, `francecentral`, `polandcentral`, `switzerlandnorth`.
- **Quota per region:** 6 vCPUs and 3 Standard public IPs, so the honeynet and the attacker run in different regions.
- **Identity:** the components sign in to each other with managed identities. Access keys are disabled on the log workspace and the AI model, and shared access signatures on the fast-path trigger.
- **Cost:** student subscription, so everything is destroyed after each session.
