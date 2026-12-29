# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-30

### Added

- Sentinel Workbook *Honeynet overview*: attacks, blocks, time to contain, posture and attacker commands. It only reads data.
- README: runbook, troubleshooting and evaluation results.

### Changed

- README, `STATUS.md`, this changelog and `docs/index.md` describe the system as built.

## [0.9.0] - 2026-12-28

Feature-complete version, used for the evaluation.

### Added

- **Infrastructure:** network, security groups, SSH and web/MySQL decoys, production web server.
- **Telemetry:** Log Analytics workspace, Azure Monitor Agent, custom tables for Cowrie and OpenCanary, VNet flow logs.
- **Detection:** Microsoft Sentinel rules for any decoy contact and for SSH brute force.
- **Response:** Logic Apps that block an attacker on the decoy and prod subnets and remove the block when it ends. Guardrails: allowlist, limit on active blocks, expiry.
- **Fast path:** a sensor on the SSH decoy that reports new connections straight to a Logic App, without a stored secret.
- **Decoy realism:** Ubuntu 24.04 persona for the SSH decoy, and a check for known Cowrie traces.
- **Threat posture:** fixed thresholds set `NORMAL`, `ALERT` or `UNDER_ATTACK`, which decides how long a new block lasts.
- **AI posture:** a hosted language model may raise the threshold result but never lower it, with the thresholds as fallback.
- **Attack harness:** attacker VM in its own Terraform root, scripted evaluation runs, and a tool that compares them with the logs.
- **Scenario specification** with requirements and acceptance criteria (`docs/scenario_spec.md`).
- Offline tests for the Terraform code and the Python scripts.

### Changed

- The honeynet runs in `polandcentral`, because the VM sizes and quota of the student subscription are available there. Log Analytics and Sentinel stay in `germanywestcentral`.
- Microsoft Sentinel and Logic Apps carry out detection and response, instead of the custom Python daemon planned at first.
- Each deployment gets its own workspace name, so Sentinel does not refer to a deleted workspace.
- Cowrie and OpenCanary are installed in pinned versions.

### Fixed

- An attacker who returns while an incident is still open is blocked again.
- Alerts name the decoy that was contacted.
- The time-to-contain query handles repeated and expired blocks.

### Removed

- Terraform plan files are no longer tracked by git.

## [0.2.0] - 2026-11-09

Tagged `v0.2`.

### Changed

- Revised the system design draft (`docs/03_system_design.md`) and the documentation index.

## [0.1.0] - 2026-09-14

### Added

- Initial project layout and directory scaffolding (`infra/`, `daemon/`, `telemetry/`, `docs/`).
- Remote Terraform state backend in Azure Storage Account (`rg-terraform-state` / `tfstate`) with blob lease locking.
- Baseline documentation skeletons (`docs/01_introduction.md` through `docs/06_conclusion.md`).
- Thesis system architecture design and MAPE-K diagram specification (`docs/03_system_design.md`).
- Local Python virtual environment with base Azure SDK management libraries (`azure-identity`, `azure-mgmt-network`).
- Root `.gitignore` enforcing secret isolation and state file exclusions.
