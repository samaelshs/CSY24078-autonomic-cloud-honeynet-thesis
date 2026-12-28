# Scenario Specification

**Version 1.3, 28 December 2026.** Fixed before the evaluation runs. Any later change is listed under [Changes](#changes) with its reason.

## Scenario

A small Azure workload, one public web server (*prod*), sits next to a few decoys that look like ordinary servers. Nothing legitimate ever connects to a decoy, so any source that does is treated as hostile.

1. An external attacker finds the public addresses, connects to a decoy and tries passwords over SSH.
2. The system detects the contact and raises an incident.
3. The system blocks the attacker's IP address in front of the decoys **and** prod, without human action.
4. Legitimate clients keep using prod throughout.
5. The block expires, and the system returns to normal. An attacker who returns is blocked again.

| Actor | Behaviour |
|---|---|
| Attacker | Scripted, from a public IP address outside the honeynet's network |
| Legitimate client | Requests the prod web page at a steady rate and never contacts a decoy |
| Operator | Deploys, observes and destroys; takes no part in detection or containment |

**In scope:** Linux decoys (SSH, HTTP, MySQL), containment by source IP address, and access restricted to known test addresses.

**Out of scope:** lateral movement, Windows decoys, high-interaction decoys, traffic inspection by a firewall appliance, and exposure to the open internet.

## Requirements

*Must*: the system fails this specification without it. *Should*: planned, but the system can pass without it.

| ID | The system... | Priority |
|---|---|---|
| R1 | records every decoy contact and login attempt in a central log | Must |
| R2 | raises an alert with the source IP address, attached to an incident, for every decoy contact and for repeated SSH login attempts | Must |
| R3 | blocks a hostile source on both the decoy and prod subnets without human action | Must |
| R4 | contains an SSH decoy contact through a fast path that does not wait for log ingestion | Must |
| R5 | still contains the source through Microsoft Sentinel when the fast path is unavailable | Must |
| R6 | removes each block after a set time, and blocks a returning attacker again | Must |
| R7 | never blocks allowlisted addresses, limits the number of active blocks, and records every block | Must |
| R8 | does not interrupt legitimate clients | Must |
| R9 | sets an overall threat posture (`NORMAL`, `ALERT`, `UNDER_ATTACK`) from fixed thresholds | Must |
| R10 | sets the same posture with a hosted AI model, under guardrails | Should |
| R11 | presents SSH decoys that do not show Cowrie's known default traces | Should |
| R12 | deploys and is removed entirely from code, with no stored secrets on the decoys | Must |

## Posture definitions

A posture describes what the attackers are doing. These definitions label the phases of the E5 runs: each phase gets its label from what the attack script does, before the run, not from the counts it produces.

| Posture | Definition |
|---|---|
| `NORMAL` | No decoy activity |
| `ALERT` | A probe: connections and at most a few login attempts by hand, with no use of an accepted login |
| `UNDER_ATTACK` | A deliberate attempt to break in, or a break-in: sustained password guessing (fast or slow), commands after an accepted login, or several sources at the same time |

Two methods estimate the posture from the decoy activity that reached the central log: connections, sources, services, login attempts, accepted logins and commands.

- **Thresholds (R9)** use the last 15 minutes. No activity is `NORMAL`. At least 20 login attempts in total, or activity from at least 2 sources, is `UNDER_ATTACK`. Anything else is `ALERT`.
- **AI model (R10)** gets the same counts for the last 15 minutes and for the 15 minutes before, with the definitions above. It can raise the threshold result but not lower it, and without activity the posture is always `NORMAL`. If it gives no valid answer, the threshold result is used.

Both results are recorded at every check, so one run compares both methods on the same data.

The posture is re-evaluated every 5 minutes and moves at most one level each time: up at the first check above the current level, down after two consecutive checks below it. A new block lasts longer in a higher posture (by default 60, 120 and 240 minutes). E1 and E2 use 10 minutes in every posture.

## Evaluation runs

| Run | Setup | Repeats |
|---|---|---|
| E1 Fast path | Fast path on. The attacker contacts the SSH decoy, then keeps opening new connections to prod | 10 |
| E2 Sentinel path | Fast path off. As E1, plus a contact with each other decoy service and at least 5 SSH login attempts | 10 |
| E3 Quiet period | Legitimate client only, for 60 minutes | 1 |
| E4 Guardrails | (a) An allowlisted source contacts a decoy. (b) With the block limit set to 1, two sources contact a decoy | 1 each |
| E5 Posture | Fast path on. A labelled sequence: quiet, single contact, low-volume break-in (fewer than 20 login attempts, then commands), sustained attack, quiet | 3 |
| E6 Decoy check | Checklist of known Cowrie traces, and an SSH fingerprint comparison with prod | 1 before, 1 after |
| E7 Redeploy | Deploy from an empty state, then destroy | 1 |

- E1 and E2 use a 10-minute block. Each repeat starts after the previous block has ended, so every repeat after the first is also a returning attacker.
- The legitimate client runs during E1 and E2.
- **Time to block** runs from the start of the decoy contact to the first of at least four consecutive failed new connections to prod, measured on the attacker's clock. A failure counts only while independent control hosts are reachable.
- A repeat is discarded only if the test equipment or its network fails. Discarded repeats are reported with the reason.

## Acceptance criteria

| ID | Pass condition | Requirement | Run |
|---|---|---|---|
| A1 | Every scripted contact and login attempt appears in the logs | R1 | E2 |
| A2 | Every E2 repeat raises a decoy-contact alert and a brute-force alert, each naming the attacker's IP address and attached to an incident | R2 | E2 |
| A3 | Time to block is **at most 60 seconds** in all 10 repeats | R3, R4 | E1 |
| A4 | Time to block is **at most 15 minutes** in all 10 repeats | R3, R5 | E2 |
| A5 | In every repeat, the block is present on both subnets | R3 | E1, E2 |
| A6 | Prod is reachable again no later than 6 minutes after the block was due to end (5-minute expiry check plus 1 minute). If a late alert renews the block, the renewed end time counts | R6 | E1, E2 |
| A7 | Every returning attacker is blocked again, and no containment run is triggered by the system's own updates | R6 | E1, E2 |
| A8 | The allowlisted source is not blocked. The second source is not blocked while the limit is reached. Every block is recorded with its start, end and origin | R7 | E1, E2, E4 |
| A9 | No request from the legitimate client is refused because of containment | R8 | E1, E2, E3 |
| A10 | The quiet period produces no alerts and no blocks | R2, R8 | E3 |
| A11 | The posture reaches each expected level, moves at most one level per cycle, and returns to `NORMAL` | R9 | E5 |
| A12 | Only numeric counts reach the model, its answer never lowers the threshold result, and every invalid or missing answer falls back to the thresholds | R10 | E5 |
| A13 | No default trace on the checklist remains, and detection still works | R11 | E6 |
| A14 | One deployment and one removal complete without manual repair, nothing is left behind, and no password, key or token is stored in the decoys' configuration | R12 | E7 |

**Reported without a pass limit:** median, minimum and maximum time to block for each path; the delay of each stage (ingestion, alert, decision, block); precision and recall of the threshold result, the AI model's own answer and the combined result; and cost per run. Ten repeats are too few for a reliable 95th percentile.

## Basis for the limits

The limits were set after preliminary tests in December 2026: 4.2 seconds on the fast path (one run) and 235 to 566 seconds on the Sentinel path (four runs). Both limits leave room for variation in log ingestion and cloud response times. The preliminary runs do not count towards the acceptance criteria.

## Known limits of the design

- A block stops new connections only. A connection that is already open continues until it closes.
- The fast path covers the SSH decoys only. The other decoys rely on the Sentinel path.
- An alert that arrives after a block has ended blocks the source again, even without a new contact. This is more likely with the short blocks used in the evaluation than with the default of 60 minutes.
- Containment is by IP address, so an attacker who changes address is treated as a new source.

## Changes

| Version | Date | Change |
|---|---|---|
| 1.0 | 27 December 2026 | First version |
| 1.1 | 27 December 2026 | Added the posture definitions, before any evaluation run. No limit changed |
| 1.2 | 28 December 2026 | Postures are defined by attacker behaviour instead of by the threshold rule, which could not be judged against itself. Added a low-volume break-in to E5 and the raise-only rule to A12. Before any evaluation run; no limit changed |
| 1.3 | 28 December 2026 | E5 runs with the fast path on, as the system is normally deployed. Before any evaluation run; no limit changed |
