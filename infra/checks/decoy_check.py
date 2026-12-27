#!/usr/bin/env python3
"""Checks how convincing the SSH decoy is (experiment E6, requirement R11, stage 5R).

  traces       logs in to the decoy and looks for Cowrie's known default traces
  fingerprint  records what the decoy's SSH server offers, plus the facts its shell reports
  compare      compares a decoy fingerprint with prod's (from ssh_facts.sh)

  python infra/checks/decoy_check.py traces <decoy ip> --json after.json
  python infra/checks/decoy_check.py fingerprint <decoy ip> --json decoy.json
  python infra/checks/decoy_check.py compare decoy.json prod.txt

Every run is real contact with a decoy: it raises alerts, and the source IP is blocked unless it
is in legit_client_cidrs. A blocked IP cannot open the later connections, so run this from an
allowlisted IP. Needs Python 3.9+ and the OpenSSH client (8.4 or later); no other packages.
Exit code: 0 all passed, 1 a check failed, 2 the check could not run.
"""

import argparse
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

MARK = "=====check-"


class CheckError(Exception):
    pass


HOST_FACTS = {
    "os": "cat /etc/os-release",
    "kernel": "uname -r",
    "cpu": "cat /proc/cpuinfo",
    "cpus": "nproc",
    "memory GiB": "cat /proc/meminfo",
}

# (name, command, pattern that gives Cowrie away, pattern a real Ubuntu 24.04 shows).
# The traces are the output of stock Cowrie at the pinned commit; the older ones (kernel 3.2,
# Debian 7) are from earlier Cowrie versions and are listed in published honeypot checks.
TRACES = [
    ("os-release", "cat /etc/os-release", r"Debian GNU", r'PRETTY_NAME="Ubuntu 24\.04'),
    ("issue", "cat /etc/issue", r"Debian", r"^Ubuntu 24\.04"),
    ("debian_version", "cat /etc/debian_version", r"^(7|12)\.", r"trixie/sid"),
    ("message of the day", "cat /etc/motd", r"Debian GNU/Linux", r"Welcome to Ubuntu 24\.04"),
    ("kernel", "uname -a", r"Debian|6\.1\.0-21-amd64|3\.2\.0-4-amd64", r"^Linux \S+ \d.* x86_64 x86_64 x86_64 GNU/Linux"),
    ("/proc/version", "cat /proc/version", r"[Dd]ebian", r"^Linux version"),
    ("host name", "cat /etc/hostname", r"svr0\d|nas3", r"^[a-z0-9-]+$"),
    ("hosts file", "cat /etc/hosts", r"svr0\d|nas3", r"127\.0\.0\.1"),
    ("home directories", "ls /home", r"\bphil\b", r"ubuntu"),
    ("accounts", "cat /etc/passwd", r"^phil:|Phil California|^libuuid:", r"^ubuntu:x:1000:"),
    ("groups", "cat /etc/group", r"\bphil\b|vboxsf", r"^ubuntu:x:1000:"),
    ("password hashes", "cat /etc/shadow", r"4aOmWdpJ|ErqInBoz|:15800:", r"^root:\$y\$"),
    ("cpuinfo", "cat /proc/cpuinfo", r"E5-2680 v4", r"^model name"),
    ("lscpu", "lscpu", r"E5-2680 v4", r"^Model name|^ +Model name"),
    ("meminfo", "cat /proc/meminfo", r"MemTotal: +4054744 kB", r"^MemTotal:"),
    ("disks", "df -h", r"65626fdc|^rootfs", r"^Filesystem"),
    ("mounts", "mount", r"type ext3|/lib/init/rw", r" on / type "),
    ("kernel log", "dmesg", r"2\.6\.26-2-686|440BX", r""),
    ("PCI devices", "lspci", r"RS880|GeForce", r""),
    ("processes", "ps aux", r"ejabberd|Jul2[23]", r"/sbin/init|/bin/bash|sshd"),
    ("interfaces (ifconfig)", "ifconfig", r"Link encap", r"flags=\d+<UP"),
    ("interfaces (ip)", "ip addr", r"command not found|Exec format", r"^\d+: \w+.*mtu"),
    ("sockets", "netstat -an", r"upstart|acpid", r"0\.0\.0\.0:22 .*LISTEN"),
    ("services", "service --status-all", r"lightdm|whoopsie|mountkernfs", r"\[ \+ \]  ssh"),
    ("lsb_release", "lsb_release -a", r"command not found|Exec format", r"Ubuntu 24\.04"),
    ("bash version", "help", r"version 4\.2\.37", r"version 5\.2\.21"),
    ("ssh client", "ssh -V", r"7\.9p1", r"OpenSSH_9\.6p1 Ubuntu"),
    ("python", "python3 --version", r"Exec format|2\.7\.11", r"^Python 3\.12"),
    ("gcc", "gcc --version", r"4\.7\.2|Debian", r"^gcc \(Ubuntu 13\."),
    ("busybox", "busybox", r"1\.20\.2|Debian", r"v1\.36\.1 \(Ubuntu"),
    ("perl", "perl -v", r"v5\.14\.2", r"v5\.38"),
    ("sudo", "sudo -V", r"1\.8\.5p2", r"1\.9\.15p5"),
    ("apt version", "apt-get --version", r"1\.0\.9\.8\.1", r"^apt 2\."),
    ("apt download", "apt-get install tree", r"ftp\.debian\.org|_i386\.deb", r"ubuntu noble"),
    ("yum", "yum --version", r"^(?!.*command not found).+", r"command not found"),
    ("editor", "vi", r"E82", r""),
    ("file dates", "ls -l /etc/passwd", r"\d{4}-\d\d-\d\d \d\d:\d\d", r" [A-Z][a-z]{2} [ \d]\d +[\d:]{4,5} /?"),
    ("word size", "getconf LONG_BIT", r"^32", r"^64"),
    ("programs without emulation", "systemctl status ssh", r"Exec format|command not found", r""),
    ("file contents", "cat /etc/ssh/sshd_config", r"\A\s*\Z", r"Subsystem\s+sftp"),
    # Traces of this project's own setup, not of stock Cowrie.
    ("setup hidden: processes", "ps -ef", r"(?i)cowrie|twistd|honey|azuremonitor|cloud-init|/var/lib/cloud", r"PID"),
    ("setup hidden: files", "ls /opt /etc /etc/systemd/system /home", r"(?i)cowrie|honey|azuremonitor", r"passwd"),
    ("setup hidden: accounts", "cat /etc/passwd /etc/group /etc/shadow", r"(?i)cowrie|azureadmin", r"^root:"),
]

# Accepted by stock Cowrie, refused by the persona.
REFUSED = [("root", "wrong-Password-1"), ("phil", "phil"), ("tomcat", "s3cret"), ("oracle", "oracle"), ("nobody1", "x")]
ACCEPTED = [("root", "123456"), ("root", "password"), ("admin", "admin"), ("ubuntu", "ubuntu"), ("test", "test")]


# --- SSH ----------------------------------------------------------------------------------

def ssh(target, options=(), command=(), password=None, stdin="", timeout=90):
    """Runs the OpenSSH client and returns (exit code, stdout, stderr). The password is given
    through SSH_ASKPASS, so it needs no terminal and no extra tool."""
    host, port = target
    with tempfile.TemporaryDirectory() as folder:
        # A fresh known_hosts per call: every deployment has new host keys, and a changed key makes
        # the client refuse password login. os.devnull would not do: on Windows it becomes a real file.
        arguments = ["ssh", "-p", str(port), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=known_hosts",
                     "-o", "ConnectTimeout=10", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1",
                     *options, host, *command]
        env = dict(os.environ)
        if password is not None:
            helper = os.path.join(folder, "askpass.bat" if os.name == "nt" else "askpass.sh")
            with open(helper, "w", encoding="ascii") as f:
                f.write("@echo %DECOY_PASSWORD%\n" if os.name == "nt" else '#!/bin/sh\necho "$DECOY_PASSWORD"\n')
            os.chmod(helper, stat.S_IRWXU)
            env.update(SSH_ASKPASS=helper, SSH_ASKPASS_REQUIRE="force", DISPLAY=":0", DECOY_PASSWORD=password)
        try:
            result = subprocess.run(arguments, input=stdin.encode(), capture_output=True, env=env, cwd=folder,
                                    timeout=timeout, check=False)
        except subprocess.TimeoutExpired as error:
            raise CheckError(f"ssh to {host}:{port} did not finish in {timeout} s") from error
    return (result.returncode, result.stdout.decode("utf-8", "replace").replace("\r\n", "\n"),
            result.stderr.decode("utf-8", "replace").replace("\r\n", "\n"))


def login_works(target, user, password):
    host, port = target
    code, output, errors = ssh((f"{user}@{host}", port), password=password, command=["echo login-ok"])
    if "login-ok" in output:
        return True
    if "Permission denied" in errors:
        return False
    raise CheckError(f"login test {user} gave no clear answer (exit {code}): {errors.strip()[-300:]}")


def run_commands(target, login, commands):
    """All commands in one connection, so a block that starts meanwhile does not cut it off."""
    host, port = target
    script = "".join(f"echo {MARK}{i}\n{command} 2>&1\n" for i, command in enumerate(commands))
    code, output, errors = ssh((f"{login[0]}@{host}", port), options=["-T"], password=login[1], stdin=script + "exit\n")
    if MARK not in output:
        raise CheckError(f"no shell on {host}:{port} (exit {code}): {errors.strip()[-300:]}")
    return split_output(output, len(commands))


def split_output(output, expected):
    parts = re.split(rf"^{re.escape(MARK)}\d+\n", output, flags=re.M)[1:]
    if len(parts) != expected:
        raise CheckError(f"expected the output of {expected} commands, got {len(parts)}")
    return parts


# --- Trace checklist ------------------------------------------------------------------------

def judge(output, trace, expect):
    return not re.search(trace, output, re.M) and bool(re.search(expect, output, re.M))


def trace_results(target, login):
    results = []
    outputs = run_commands(target, login, [check[1] for check in TRACES])
    for (name, command, trace, expect), output in zip(TRACES, outputs):
        found = re.search(trace, output, re.M)
        evidence = found.group(0).strip() if found else output.strip().split("\n")[0]
        results.append({"check": name, "how": command, "passed": judge(output, trace, expect),
                        "trace": bool(found), "evidence": evidence[:160]})
    for wanted, logins in ((False, REFUSED), (True, ACCEPTED)):
        for user, password in logins:
            works = login_works(target, user, password)
            results.append({"check": f"login {user}/{password}", "how": "accept" if wanted else "refuse",
                            "passed": works == wanted, "trace": works and not wanted,
                            "evidence": "accepted" if works else "refused"})
    return results


# --- Fingerprint --------------------------------------------------------------------------------

FIELDS = {
    "KEX algorithms": "key exchange",
    "host key algorithms": "host keys",
    "ciphers stoc": "ciphers",
    "MACs stoc": "macs",
    "compression stoc": "compression",
}


def parse_fingerprint(text):
    """Reads the output of ssh -vv (the server's half) and the "fact" lines of ssh_facts.sh."""
    found, server = {}, False
    for line in text.splitlines():
        if match := re.match(r"fact ([^:]+): (.*)", line):
            found[match[1]] = [match[2].strip()]
        elif match := re.search(r"remote software version (.*)", line):
            found["version"] = [match[1].strip()]
        elif "peer server KEXINIT" in line:
            server = True
        elif match := re.search(r"Authentications that can continue: (.*)", line):
            found.setdefault("login methods", match[1].strip().split(","))
        elif server and (match := re.match(r"debug2: ([^:]+): (.*)", line)) and match[1] in FIELDS:
            found.setdefault(FIELDS[match[1]], match[2].strip().split(","))
    if "version" not in found or "key exchange" not in found:
        raise CheckError("no SSH server answer in: " + text.strip()[-300:])
    return found


def host_facts(outputs):
    release, kernel, cpuinfo, cpus, meminfo = outputs
    patterns = ((r'^PRETTY_NAME="(.*)"', release), (r"^(\S+)", kernel), (r"^model name\s*: (.*)", cpuinfo),
                (r"^(\d+)", cpus), (r"^MemTotal:\s+(\d+)", meminfo))
    values = [m[1].strip() if (m := re.search(p, text, re.M)) else "" for p, text in patterns]
    values[4] = f"{int(values[4] or 0) / 1048576:.1f}"
    return {name: [value] for name, value in zip(HOST_FACTS, values)}


def fingerprint(target, login):
    host, port = target
    _, _, debug = ssh((f"probe@{host}", port), options=["-vv", "-o", "BatchMode=yes"], command=["true"])
    return {**host_facts(run_commands(target, login, list(HOST_FACTS.values()))), **parse_fingerprint(debug)}


def compare(decoy, prod):
    rows = []
    for field in dict.fromkeys([*prod, *decoy]):
        ours, theirs = decoy.get(field, []), prod.get(field, [])
        rows.append({"field": field, "same": ours == theirs, "both": [x for x in theirs if x in ours],
                     "only on decoy": [x for x in ours if x not in theirs],
                     "only on prod": [x for x in theirs if x not in ours]})
    return rows


# --- Command line ---------------------------------------------------------------------------------

def save(path, kind, target, body):
    if path:
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"kind": kind, "target": target, "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                       **body}, f, indent=2)


def load_fingerprint(path):
    with open(path, "rb") as f:
        raw = f.read()
    # PowerShell 5.1 writes redirected output as UTF-16.
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")
    return json.loads(text)["fingerprint"] if text.lstrip().startswith("{") else parse_fingerprint(text)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("traces", "fingerprint"):
        sub = commands.add_parser(name)
        sub.add_argument("host")
        sub.add_argument("--port", type=int, default=22)
        sub.add_argument("--login", default="root:123456", help="user:password the decoy accepts")
        sub.add_argument("--json", help="also save the result to this file")
    sub = commands.add_parser("compare")
    sub.add_argument("decoy", help="JSON file from fingerprint")
    sub.add_argument("prod", help="output of ssh_facts.sh on prod, or a JSON file from fingerprint")
    sub.add_argument("--json", help="also save the result to this file")
    options = parser.parse_args(argv)

    if options.action == "compare":
        rows = compare(load_fingerprint(options.decoy), load_fingerprint(options.prod))
        for row in rows:
            print(f"{'same' if row['same'] else 'DIFFERENT':<10} {row['field']}")
            for side in ("only on decoy", "only on prod"):
                if row[side]:
                    print(f"{'':<10}   {side}: {', '.join(row[side])}")
        save(options.json, "comparison", "decoy vs prod", {"rows": rows})
        return 0

    target, login = (options.host, options.port), options.login.split(":", 1)
    if options.action == "fingerprint":
        found = fingerprint(target, login)
        for field, values in found.items():
            print(f"{field + ':':<15} {', '.join(values)}")
        save(options.json, "fingerprint", options.host, {"fingerprint": found})
        return 0

    results = trace_results(target, login)
    for row in results:
        print(f"{'ok' if row['passed'] else 'FAILED':<7} {row['check']:<28} {row['evidence']}")
    failed = [row for row in results if not row["passed"]]
    print(f"\n{len(results) - len(failed)} of {len(results)} passed, {sum(row['trace'] for row in results)} known traces found")
    save(options.json, "traces", options.host, {"results": results})
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except CheckError as error:
        print(f"check could not run: {error}", file=sys.stderr)
        sys.exit(2)
