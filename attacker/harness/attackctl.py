#!/usr/bin/env python3
"""Controls the attack harness from the operator's PC (stage 8).

  python attacker/harness/attackctl.py vars e1             flags for deploying the honeynet for E1
  python attacker/harness/attackctl.py start e1 --repeats 10
  python attacker/harness/attackctl.py status              what the VM is doing now
  python attacker/harness/attackctl.py stop
  python attacker/harness/attackctl.py collect <run id> --out <folder>

"vars" prints a Terraform variable file. Save it as UTF-8 outside the repo, for example
e1.tfvars.json, and deploy with it from infra/:  terraform apply -var-file=<path>/e1.tfvars.json
Read the plan first when a honeynet is already running: a change to the fast path or to the
playbooks can replace the SSH decoy (D28).

"start" sends the current harness.py and a plan to the attacker VM and returns; the run then
needs neither this PC nor its network. --delay-minutes starts it later (for a demo). "collect"
downloads the results, exports the honeynet's logs for the same period and compares the two. Do
that before "terraform destroy": the logs are deleted with the workspace.

Needs the Azure CLI (signed in) and Terraform, with both roots deployed.
"""

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ATTACKER = os.path.dirname(HERE)
HONEYNET = os.path.join(os.path.dirname(ATTACKER), "infra")
SCENARIOS = ("e1", "e2", "e3", "e4a", "e4b", "e5")

# Honeynet settings per run, from docs/scenario_spec.md. E5 keeps the fast path on (D28).
EQUAL_BLOCKS = {"posture_block_multipliers": {"alert": 1, "under_attack": 1}}
SETTINGS = {
    "e1": {"fast_path_enabled": True, **EQUAL_BLOCKS},
    "e2": {"fast_path_enabled": False, **EQUAL_BLOCKS},
    "e3": {},
    "e4a": {},
    "e4b": {"max_active_blocks": 1},
    "e5": {},
}

QUERIES = {
    "cowrie": "Cowrie_CL | extend Ingested = ingestion_time()",
    "opencanary": "OpenCanary_CL | extend Ingested = ingestion_time()",
    "posture": "Posture_CL",
    "alerts": "SecurityAlert",
    "incidents": "SecurityIncident",
    "watchlist": "Watchlist | where _DTItemType == 'watchlist-item'",
}


class ControlError(Exception):
    pass


def call(command, cwd=None):
    program = shutil.which(command[0])           # finds az.cmd on Windows
    if not program:
        raise ControlError(f"{command[0]} is not installed")
    result = subprocess.run([program, *command[1:]], cwd=cwd, capture_output=True, text=True, encoding="utf-8", check=False)
    if result.returncode:
        raise ControlError(f"{' '.join(command[:4])} failed: {result.stderr.strip()[-600:]}")
    return result.stdout


def outputs(folder):
    values = {name: item["value"] for name, item in json.loads(call(["terraform", "output", "-json"], folder)).items()}
    if not values:
        raise ControlError(f"nothing is deployed in {folder}")
    return values


# --- Before a run ---------------------------------------------------------------------------------

def honeynet_settings(scenario, ips):
    attackers = [ips["attacker"], ips["attacker2"]]
    if scenario == "e4a":
        attackers.append(ips["client"])           # the allowlisted source must reach the decoy
    return {
        "decoy_profile": "small-dmz",
        "block_minutes": 10,
        "attacker_source_cidrs": [f"{ip}/32" for ip in attackers],
        "legit_client_cidrs": [f"{ips['client']}/32"],
        **SETTINGS[scenario],
    }


def make_plan(scenario, honeynet, results, repeats, started, extra):
    decoys = {d["role"]: d["public_ip"] for d in honeynet["decoys"].values()}
    plan = {
        "run_id": f"{scenario}-{started:%Y%m%d-%H%M%S}",
        "scenario": scenario,
        "repeats": repeats,
        "prod": honeynet["prod_public_ip"],
        "ssh_decoy": decoys.get("ssh"),
        "web_decoy": decoys.get("web-db"),
        "upload": results,
        **extra,
    }
    if scenario == "e2" and not plan["web_decoy"]:
        raise ControlError("E2 contacts every decoy service: deploy the honeynet with decoy_profile = small-dmz")
    return plan


def start_script(plan, harness, delay_minutes):
    folder = f"/var/lib/harness/{plan['run_id']}"
    packed = base64.b64encode(json.dumps(plan).encode()).decode()
    timer = f"--on-active={delay_minutes}min " if delay_minutes else ""
    return "\n".join([
        "set -e",
        "cloud-init status --wait >/dev/null || true",
        "if systemctl list-units --all --plain --no-legend 'harness-*' | grep -Eq ' (active|activating) '; then",
        "  echo 'a run is already active or scheduled'; exit 1",
        "fi",
        f"mkdir -p {folder}",
        f"base64 -d > {folder}/harness.py <<'END'", base64.b64encode(harness).decode(), "END",
        f"base64 -d > {folder}/plan.json <<'END'", packed, "END",
        f"systemd-run --unit=harness-{plan['run_id']} {timer}"
        f"/usr/bin/python3 {folder}/harness.py {folder}/plan.json 2>&1",
        "echo started-ok",
    ]) + "\n"


def on_vm(vm, script):
    """Runs a script on the VM and returns what it printed (Azure keeps the last 4 KB)."""
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "script.sh")
        with open(path, "w", encoding="ascii", newline="\n") as f:
            f.write(script)
        answer = json.loads(call(["az", "vm", "run-command", "invoke", "-g", vm["resource_group"], "-n", vm["name"],
                                  "--command-id", "RunShellScript", "--scripts", f"@{path}", "-o", "json"]))
    return answer["value"][0]["message"]


# --- After a run ------------------------------------------------------------------------------------

def compare_logs(events, cowrie, opencanary, ips):
    """Which scripted contacts and logins reached the logs (criterion A1). Contacts are matched
    by source address and port, SSH logins by their unique password."""
    logged_ports = Counter(("ssh", r["src_ip"], int(r["src_port"])) for r in cowrie
                           if r["eventid"] == "cowrie.session.connect")
    for row in opencanary:
        if int(row["logtype"]) >= 2000:
            service = {80: "http", 3306: "mysql"}.get(int(row["dst_port"]), str(row["dst_port"]))
            logged_ports[(service, row["src_host"], int(row["src_port"]))] += 1
    logged_logins = {(r["src_ip"], r["username"], r["password"]) for r in cowrie if r["eventid"].startswith("cowrie.login.")}

    report = {}
    for kind in ("contact", "login"):
        done = [e for e in events if e["kind"] == kind]
        if kind == "contact":
            missing = [e for e in done if not logged_ports[(e["service"], ips[e["role"]], e["src_port"])]]
        else:
            missing = [e for e in done if (ips[e["role"]], e["username"], e["password"]) not in logged_logins]
        report[kind + "s"] = {"scripted": len(done), "logged": len(done) - len(missing), "missing": missing}
    return report


def query_logs(workspace_id, query, start, end):
    customer = call(["az", "resource", "show", "--ids", workspace_id, "--query", "properties.customerId", "-o", "tsv"]).strip()
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "query.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"query": query, "timespan": f"{start}/{end}"}, f)
        table = json.loads(call(["az", "rest", "--method", "post", "--resource", "https://api.loganalytics.io",
                                 "--url", f"https://api.loganalytics.io/v1/workspaces/{customer}/query",
                                 "--body", f"@{path}"]))["tables"][0]
    names = [c["name"] for c in table["columns"]]
    return [dict(zip(names, row)) for row in table["rows"]]


def collect(run_id, out, attacker, honeynet):
    folder = os.path.join(out, run_id)
    os.makedirs(folder, exist_ok=True)
    store = attacker["results"]
    call(["az", "storage", "blob", "download-batch", "--account-name", store["account"], "-s", store["container"],
          "--pattern", f"{run_id}/*", "-d", out, "--auth-mode", "login", "--overwrite", "-o", "none"])
    if not os.path.exists(os.path.join(folder, "events.jsonl")):
        raise ControlError(f"no results for {run_id} yet")
    with open(os.path.join(folder, "events.jsonl"), encoding="utf-8") as f:
        events = [json.loads(line) for line in f]

    first = datetime.fromisoformat(events[0]["time"].replace("Z", "+00:00")) - timedelta(minutes=2)
    start, end = f"{first:%Y-%m-%dT%H:%M:%SZ}", f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}"
    logs = {}
    for name, query in QUERIES.items():
        logs[name] = query_logs(honeynet["log_analytics_workspace"]["id"], query, start, end)
        save(os.path.join(folder, f"{name}.json"), logs[name])
    report = compare_logs(events, logs["cowrie"], logs["opencanary"], attacker["public_ips"])
    save(os.path.join(folder, "log_check.json"), report)
    return folder, logs, report


def save(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


# --- Command line -------------------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    commands = parser.add_subparsers(dest="action", required=True)
    sub = commands.add_parser("vars")
    sub.add_argument("scenario", choices=SCENARIOS)
    sub = commands.add_parser("start")
    sub.add_argument("scenario", choices=SCENARIOS)
    sub.add_argument("--repeats", type=int, default=1)
    sub.add_argument("--delay-minutes", type=int, default=0)
    sub.add_argument("--set", action="append", default=[], metavar="NAME=VALUE", help="override a default of harness.py")
    commands.add_parser("status")
    commands.add_parser("stop")
    sub = commands.add_parser("collect")
    sub.add_argument("run_id")
    sub.add_argument("--out", required=True, help="folder for the results")
    options = parser.parse_args(argv)

    attacker = outputs(ATTACKER)
    if options.action == "vars":
        # A var file, because quotes inside -var get lost between shells.
        print(json.dumps(honeynet_settings(options.scenario, attacker["public_ips"]), indent=2))
    elif options.action == "start":
        extra = {}
        for item in options.set:
            name, _, value = item.partition("=")
            extra[name] = json.loads(value)
        plan = make_plan(options.scenario, outputs(HONEYNET), attacker["results"], options.repeats,
                         datetime.now(timezone.utc), extra)
        with open(os.path.join(HERE, "harness.py"), "rb") as f:
            message = on_vm(attacker["vm"], start_script(plan, f.read(), options.delay_minutes))
        if "started-ok" not in message:
            raise ControlError(f"the run did not start: {message}")
        print(plan["run_id"])
    elif options.action == "status":
        print(on_vm(attacker["vm"], "systemctl list-units --all --plain --no-legend 'harness-*'\n"
                    "latest=$(ls -td /var/lib/harness/*/ | head -1); echo \"$latest\"\n"
                    "tail -n 6 \"$latest/events.jsonl\" | cut -c1-300\n"
                    "grep -E 'seconds_to_block|passed|status' \"$latest/summary.json\" | tail -n 25\n"
                    "journalctl -u 'harness-*' -n 5 --no-pager -o cat | cut -c1-300\n"))
    elif options.action == "stop":
        print(on_vm(attacker["vm"], "systemctl stop 'harness-*.timer' 'harness-*.service'; echo stopped\n"))
    else:
        if not re.fullmatch(r"e\d[ab]?-\d{8}-\d{6}", options.run_id):
            raise ControlError("that is not a run id")
        folder, logs, report = collect(options.run_id, options.out, attacker, outputs(HONEYNET))
        print(f"saved in {folder}: " + ", ".join(f"{len(rows)} {name}" for name, rows in logs.items()))
        for kind, row in report.items():
            print(f"{kind}: {row['logged']} of {row['scripted']} in the logs")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ControlError as error:
        print(f"attackctl: {error}", file=sys.stderr)
        sys.exit(1)
