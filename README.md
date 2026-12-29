# Autonomic Cloud Honeynet

A small honeynet on Microsoft Azure that detects attackers and blocks them without human action. B.Sc. Computer Science thesis project: *Autonomic Cloud Deception: Developing an AI-Driven Honeynet for Proactive Threat Mitigation on Microsoft Azure*.

One public web server (*prod*) sits next to decoys that look like ordinary servers. Nothing legitimate ever connects to a decoy, so any source that does is treated as hostile: its IP address is blocked in front of the decoys **and** prod, and the block is removed again after a set time.

- [How it works](#how-it-works)
- [Evaluation results](#evaluation-results)
- [Repository layout](#repository-layout)
- [Runbook](#runbook): deploy, attack, collect, destroy
- [Troubleshooting](#troubleshooting)

The scenario, requirements and acceptance criteria are in [docs/scenario_spec.md](docs/scenario_spec.md). Current progress is in [STATUS.md](STATUS.md).

## How it works

The system is a closed control loop that follows the MAPE-K model.

| Stage | What it does | Built with |
|---|---|---|
| **Monitor** | Collects every connection, login attempt and command on the decoys | Cowrie (SSH) and OpenCanary (HTTP, MySQL) on Linux VMs, Azure Monitor Agent, Log Analytics |
| **Analyze** | Raises an alert for any decoy contact and for repeated SSH logins; sets the overall threat posture every 5 minutes | Microsoft Sentinel rules (KQL), a posture playbook, a hosted language model (`gpt-oss-120b`) |
| **Plan** | Decides whether to block and for how long: allowlist, limit on active blocks, block length by posture | Logic Apps |
| **Execute** | Adds the address to a deny rule on both subnets, and removes it when the block ends | Logic Apps with managed identities, network security groups |
| **Knowledge** | Keeps active blocks, the current posture and the log of posture decisions | Sentinel watchlists, Log Analytics |

An attacker can be blocked through two paths:

- **Fast path:** a sensor on the SSH decoy reports a new connection straight to a Logic App. It takes seconds.
- **Sentinel path:** log ingestion, detection rule, incident, playbook. It takes minutes, covers every decoy, and is the backstop when the fast path is unavailable.

The posture is `NORMAL`, `ALERT` or `UNDER_ATTACK`. Fixed thresholds set it, and the language model may raise that result but never lower it. The model receives only counts, never text typed by an attacker. Without a valid answer from the model, the thresholds decide.

## Evaluation results

Runs of 28 and 29 December 2026, on the code tagged `v0.9.0`. All 14 acceptance criteria passed.

| Measurement | Result |
|---|---|
| Time to block, fast path (10 runs) | median 4.9 s, range 3.7 to 6.2 s (limit 60 s) |
| Time to block, Sentinel path (10 runs) | median 306 s, range 269 to 462 s (limit 15 min) |
| Requests from the legitimate client refused | 0 of 57,856 in the attack, posture and quiet runs |
| Quiet hour | no alerts, no blocks |
| `UNDER_ATTACK` recognised, per posture check | thresholds 9 of 19, model 19 of 19, no false `UNDER_ATTACK` |
| Known Cowrie traces on the SSH decoy | none (53 of 53 checks passed, before and after the attacks) |
| Rebuild from nothing | 75 resources deployed in 7 min and destroyed in 15 min, no manual repair |

Limits of these results: one attacker address, one deployment, about one day, and scripted attacks from known addresses. The three posture sequences run the same script, so their figures are not a general accuracy. The model answered every check, so its fallback was not triggered during the evaluation; it was tested earlier with two forced failures.

## Repository layout

```text
├── attacker/          # Attacker VM (its own Terraform root and state)
│   └── harness/       # Scripted evaluation runs, and the tool that starts and collects them
├── docs/              # Scenario specification and thesis chapters
├── infra/             # The honeynet (Terraform root)
│   ├── checks/        # Decoy realism check
│   ├── detections/    # Sentinel rules and posture counts (KQL)
│   ├── modules/decoy/ # Decoy VM, SSH decoy persona, fast-path sensor
│   ├── playbooks/     # Logic App definitions, model prompt and answer schema
│   ├── queries/       # Queries for time to contain and the posture timeline
│   ├── tests/         # Offline Terraform tests
│   └── workbook/      # Queries of the Sentinel Workbook
└── daemon/            # Package list for an optional Python daemon (not built)
```

## Runbook

Run all commands from the repository folder. They are written for PowerShell. Keep the quotes around arguments that contain a dot or a bracket, because PowerShell splits them otherwise.

### 1. Prerequisites

- Terraform 1.7 or later, Azure CLI, Python 3.9 or later. The decoy check also needs the OpenSSH client (8.4 or later).
- An Azure subscription where you are **Owner**: the code creates a custom role and role assignments.
- Quota for 6 vCPUs and 3 Standard public IPs in `polandcentral`, 2 vCPUs and 3 Standard public IPs in `belgiumcentral`, and the model `gpt-oss-120b` (GlobalStandard) in `germanywestcentral`.
- A Network Watcher named `NetworkWatcher_polandcentral` in `NetworkWatcherRG`. Azure creates it with the first virtual network in that region.
- A storage account for the Terraform state, on which you have the role **Storage Blob Data Contributor**.

| Region | What runs there |
|---|---|
| `polandcentral` | Decoys, prod, network, flow logs |
| `germanywestcentral` | Log Analytics, Sentinel, Logic Apps, language model (Sentinel is not offered in `polandcentral`) |
| `belgiumcentral` | Attacker VM |

### 2. First-time setup

Sign in and select the subscription:

```powershell
az login
az account set --subscription "<subscription id>"
```

Create the two variable files, then fill in the subscription ID and an SSH public key. Git ignores `*.tfvars` files; never commit them.

```powershell
Copy-Item infra/terraform.tfvars.example infra/terraform.tfvars
Copy-Item attacker/terraform.tfvars.example attacker/terraform.tfvars
```

Initialise both roots. To use another storage account for the state, add `"-backend-config=storage_account_name=<name>"` and, if they differ, the same for `resource_group_name` and `container_name`.

```powershell
terraform -chdir=infra init
terraform -chdir=attacker init
```

### 3. Offline tests

These need no Azure resources and cost nothing. Expected: 65 and 5 Terraform tests, and 16, 11, 19, 12 and 12 Python tests. A few Python tests are skipped when an optional package or a Cowrie checkout is missing.

```powershell
terraform -chdir=infra test
terraform -chdir=attacker test
python -m unittest discover -s attacker/harness
python -m unittest discover -s infra/modules/decoy/sensor
python -m unittest discover -s infra/modules/decoy/persona
python -m unittest discover -s infra/checks
python -m unittest discover -s infra/playbooks
```

### 4. Deploy

Deploy the attacker first, because the honeynet only lets known addresses in.

```powershell
terraform -chdir=attacker apply
```

Write the honeynet settings for the planned run (`e1`, `e2`, `e3`, `e4a`, `e4b` or `e5`) to a file. The file must be UTF-8 without a byte order mark, which this command ensures in every PowerShell version:

```powershell
[IO.File]::WriteAllText("$PWD/run.tfvars.json", (python attacker/harness/attackctl.py vars e1 | Out-String))
```

Deploy the honeynet with it, about 7 minutes:

```powershell
terraform -chdir=infra apply "-var-file=../run.tfvars.json"
```

The settings file replaces `attacker_source_cidrs` and `legit_client_cidrs` from `terraform.tfvars`. To run the decoy check from your own PC (step 5), add your public address as a `/32` to **both** lists in the file before you apply: the first lets you reach the decoys, the second keeps you from being blocked.

### 5. Check the deployment

```powershell
terraform -chdir=infra output
```

- `http://<prod_public_ip>/` answers from an address in one of the two lists.
- The SSH decoy shows no known honeypot traces. Expected: 53 of 53 checks passed. This is real decoy contact, so it raises alerts, and the posture needs about 40 minutes to return to `NORMAL`.

```powershell
python infra/checks/decoy_check.py traces <public IP of the SSH decoy>
```

### 6. Run an attack

```powershell
python attacker/harness/attackctl.py start e1 --repeats 10
python attacker/harness/attackctl.py status
```

`start` prints a run ID. The run continues on the attacker VM without your PC; `--delay-minutes` starts it later and `stop` ends it.

| Run | What it does | Repeats in the evaluation | Took |
|---|---|---|---|
| `e1` | Fast path: contact, then block and unblock | 10 | 3 h 20 min |
| `e2` | Sentinel path, with the fast path off | 10 | 3 h 40 min |
| `e3` | Legitimate client only | 1 | 1 h |
| `e4a` | Allowlisted source contacts a decoy | 1 | 20 min |
| `e4b` | Second source, with a limit of one block | 1 | 10 min |
| `e5` | Labelled posture sequence | 3 | 8 h |

Between runs:

- Start `e1`, `e2` and `e4` only when no block is active. Start `e3` and `e5` only when the posture is `NORMAL`.
- **Read the plan before you change settings on a running honeynet.** A plain apply can replace the SSH decoy. Limit the change to these resources, and apply only if the plan shows nothing to add or destroy:

```powershell
terraform -chdir=infra apply "-var-file=../run.tfvars.json" "-target=azurerm_resource_group_template_deployment.playbooks" "-target=azurerm_resource_group_template_deployment.fastpath[0]" "-target=azurerm_network_security_rule.decoys_allow_services[0]"
```

- To run `e2` on a honeynet deployed for `e1`, keep the settings and stop the sensor. Use `enable` instead of `disable` to start it again afterwards.

```powershell
$rg = terraform -chdir=infra output -raw resource_group_name
az vm run-command invoke -g $rg -n vm-decoy-ssh-01 --command-id RunShellScript --scripts "systemctl disable --now honeysensor"
```

### 7. Watch and collect

- **Workbook:** Microsoft Sentinel > Workbooks > *Honeynet overview*. It shows attacks, blocks, time to contain, posture and attacker commands.
- **Queries:** paste a file from `infra/queries/` into the Logs page of the workspace.
- The Workbook and `time_to_contain.kql` measure up to the decision to block. The harness measures until the attacker's connections fail, a few seconds later. Do not mix the two.

Collect the results **before** you destroy anything, because the logs are deleted for good with the workspace. Wait at least 10 minutes after the run, so that late alerts are included. The output holds real IP addresses, so keep it outside the repository.

```powershell
python attacker/harness/attackctl.py collect <run id> --out <folder outside the repository>
```

### 8. Destroy

The VMs cost money for as long as they exist, so destroy both roots after every session. The honeynet takes about 15 minutes; the custom role is the slowest part.

```powershell
terraform -chdir=infra destroy "-var-file=../run.tfvars.json"
terraform -chdir=attacker destroy
```

Check that nothing is left. Both commands should print nothing:

```powershell
terraform -chdir=infra state list
terraform -chdir=attacker state list
```

## Troubleshooting

| Problem | Cause and solution |
|---|---|
| `AllocationFailed` during apply | Azure has no free capacity for the VM size. Azure keeps a failed VM that Terraform does not track: delete that VM and its disk, then apply again |
| `init` or `plan` is refused access to the state | Your account needs **Storage Blob Data Contributor** on the state storage account; Owner alone is not enough |
| Your own PC cannot reach prod or a decoy | Its address is not in the lists, or it was blocked after touching a decoy. A block ends by itself, at most about 5 minutes after its due time |
| The decoy check fails on many traces | The persona could not be built and Cowrie runs with its defaults. Check `/var/log/cloud-init-output.log` on the decoy |
| No rows in `Cowrie_CL` yet | Rows took 1 to 2 minutes in the evaluation, and up to 7 minutes in earlier tests with a new agent |
| The variable file is rejected with a JSON error | It has a byte order mark. Write it with the command in step 4 |

## Safety and cost

- By default, only the addresses you list can reach the decoys and prod. Exposure to the whole internet needs two settings on purpose (`exposure_mode` and `internet_exposure_approved`) and was not used in the evaluation.
- The decoys store no secrets. Their identity has no permissions, and they cannot open connections to private networks.
- A block stops new connections only. A connection that is already open continues until it closes.
- Log ingestion is capped at 0.5 GB per day (`log_daily_quota_gb`). Microsoft Sentinel is billed by ingested data after its trial.
- Inference by the model may take place outside the EU, so only counts are sent to it.
