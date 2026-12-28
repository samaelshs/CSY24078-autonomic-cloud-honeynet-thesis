#!/usr/bin/env python3
"""Attack harness (stage 8): plays the attacker and the legitimate client of the scenario spec.

Runs on the attacker VM, started by attackctl.py:  harness.py plan.json

It performs the runs E1 to E5 of docs/scenario_spec.md and writes, in the plan's folder:
  events.jsonl   everything it did and saw, one JSON object per line, with UTC times
  summary.json   one result per repeat, rewritten after each repeat
Both are copied to blob storage while the run goes on.

The harness only knows what an outsider can see. "Blocked" means that new connections to prod
fail: the first of four failures in a row, counted only while an unrelated host still answers.
Every password is unique, so each login attempt can be found again in the honeypot's log.

It connects only to the addresses in the plan. Needs Python 3.9+ and paramiko.
"""

import hashlib
import ipaddress
import json
import os
import socket
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

ROLES_PATH = "/etc/harness/roles.json"
IMDS_TOKEN_URL = "http://169.254.169.254/metadata/identity/oauth2/token"
CONTROL_HOSTS = [("1.1.1.1", 443), ("8.8.8.8", 443), ("9.9.9.9", 443)]
FAILURES_TO_BLOCK = 4
SUCCESSES_TO_UNBLOCK = 3

# A plan may override any of these.
DEFAULTS = {
    "repeats": 1,
    "ssh_port": 22, "http_port": 80, "mysql_port": 3306, "prod_port": 80,
    "lure": ["root", "123456"],       # a login the decoy accepts
    "connect_timeout": 2.0,           # seconds before a connection counts as failed
    "probe_interval": 0.25,           # attacker's probes of prod until it is blocked
    "blocked_interval": 5.0,          # the same while it is blocked
    "client_interval": 1.0,           # legitimate client's requests
    "baseline_seconds": 5,            # probes before the contact
    "settle_seconds": 300,            # quiet time after a block, to catch a late alert
    "unblock_timeout": 5400,
    "watch_seconds": 1200,            # E4a: how long the allowlisted source is watched
    "second_watch_seconds": 420,      # E4b: the same for the second source, within the first block
    "quiet_seconds": 3600,            # E3
    "e5_quiet_before": 600,
    "e5_phase_seconds": 1500,         # shortest time from one attack phase to the next
    "e5_quiet_after": 2700,
    "guess_gap": 1.0,
    "slow_guess_gap": 8.0,
    "control_hosts": CONTROL_HOSTS,
}
BLOCK_TIMEOUT = {"e1": 120, "e2": 1500, "e4b": 1500, "e5": 1500}
LIMITS = {"e1": 60, "e2": 900}        # acceptance criteria A3 and A4
COMMANDS = ["id", "uname -a", "cat /etc/passwd", "ps aux", "ls -la /home", "cat /etc/hosts"]


class HarnessError(Exception):
    pass


# --- Log ----------------------------------------------------------------------------------------

_wall, _mono = time.time(), time.monotonic()


def now():
    """UTC seconds that never jump, even if the system clock is corrected during the run."""
    return _wall + time.monotonic() - _mono


def iso(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class EventLog:
    def __init__(self, path):
        self.file = open(path, "a", encoding="utf-8")
        self.lock = threading.Lock()
        self.labels = {}

    def add(self, kind, at=None, **fields):
        event = {"time": iso(now() if at is None else at), "kind": kind, **self.labels, **fields}
        with self.lock:
            self.file.write(json.dumps(event) + "\n")
            self.file.flush()


# --- Connections --------------------------------------------------------------------------------

def connect(source, target, timeout):
    return socket.create_connection(target, timeout=timeout, source_address=(source, 0))


def http_request(source, target, timeout, method="GET", path="/", body=""):
    """One request on a new connection. Returns (status code, source port)."""
    with connect(source, target, timeout) as sock:
        port = sock.getsockname()[1]
        head = f"{method} {path} HTTP/1.0\r\nHost: {target[0]}\r\nUser-Agent: Mozilla/5.0\r\n"
        if body:
            head += f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n"
        sock.sendall((head + "\r\n" + body).encode())
        reply = b""
        while b"\r\n" not in reply:
            chunk = sock.recv(1024)
            if not chunk:
                break
            reply += chunk
    parts = reply.split(None, 2)
    if len(parts) < 2 or not parts[0].startswith(b"HTTP/"):
        raise OSError("no HTTP answer")
    return int(parts[1]), port


def any_reachable(source, hosts, timeout=2.0):
    for host, port in hosts:
        try:
            connect(source, (host, port), timeout).close()
            return True
        except OSError:
            continue
    return False


def mysql_login_packet(user):
    """A minimal MySQL 4.1 login (handshake response) with a dummy password hash."""
    flags = 0x00000200 | 0x00008000 | 0x00000001      # protocol 4.1, secure connection, long password
    body = struct.pack("<IIB23x", flags, 1 << 24, 33) + user.encode() + b"\0" + b"\x14" + b"\x5a" * 20
    return struct.pack("<I", len(body))[:3] + b"\x01" + body


def mysql_contact(source, target, timeout, user):
    with connect(source, target, timeout) as sock:
        port = sock.getsockname()[1]
        greeting = sock.recv(1024)
        if not greeting:
            raise OSError("no MySQL greeting")
        sock.sendall(mysql_login_packet(user))
        sock.recv(1024)
    return port


# --- Block detection ------------------------------------------------------------------------------

class BlockDetector:
    """Turns single probe results into "blocked" and "unblocked", each dated to the first probe
    of the series that proved it."""

    def __init__(self):
        self.blocked = False
        self.streak = 0
        self.since = None

    def feed(self, started, ok, network_ok=True):
        if not ok and not network_ok:
            self.streak = 0           # our own network is down: says nothing about a block
            return None
        if ok != self.blocked:        # nothing new: reachable while open, or failing while blocked
            self.streak = 0
            return None
        if self.streak == 0:
            self.since = started
        self.streak += 1
        if self.streak < (SUCCESSES_TO_UNBLOCK if self.blocked else FAILURES_TO_BLOCK):
            return None
        self.blocked, self.streak = not self.blocked, 0
        return ("blocked" if self.blocked else "unblocked", self.since)


class ProdProbe(threading.Thread):
    """Opens new connections to prod from one role, all the time, and records the changes."""

    def __init__(self, run, role):
        super().__init__(daemon=True)
        self.run_, self.role = run, role
        self.detector = BlockDetector()
        self.changes = []                     # ("blocked" | "unblocked", time)
        self.condition = threading.Condition()
        self.stopping = threading.Event()
        self.counts = {"ok": 0, "failed": 0, "network_down": 0}

    def run(self):
        run, plan = self.run_, self.run_.plan
        source, target = run.roles[self.role], (plan["prod"], plan["prod_port"])
        while not self.stopping.is_set():
            started, error = now(), ""
            try:
                status, _ = http_request(source, target, plan["connect_timeout"])
                if status != 200:
                    run.log.add("prod_status", started, role=self.role, status=status)
            except OSError as failure:
                error = str(failure) or type(failure).__name__
            network_ok = True
            if error and not self.detector.blocked:
                network_ok = any_reachable(source, plan["control_hosts"])
                run.log.add("prod_failed", started, role=self.role, error=error, network_ok=network_ok)
            self.counts["ok" if not error else "failed" if network_ok else "network_down"] += 1
            change = self.detector.feed(started, not error, network_ok)
            if change:
                run.log.add("prod_" + change[0], change[1], role=self.role)
                with self.condition:
                    self.changes.append(change)
                    self.condition.notify_all()
            self.stopping.wait(plan["blocked_interval" if self.detector.blocked else "probe_interval"])

    def wait_change(self, kind, after, timeout):
        """Time of the first change of this kind at or after a moment, or None."""
        def match():
            return next((at for name, at in self.changes if name == kind and at >= after), None)
        with self.condition:
            self.condition.wait_for(lambda: match() is not None, timeout)
            return match()

    def stop(self):
        self.stopping.set()
        self.join(30)


class Client(threading.Thread):
    """The legitimate client: requests the prod page at a steady rate (criterion A9)."""

    def __init__(self, run):
        super().__init__(daemon=True)
        self.run_ = run
        self.stopping = threading.Event()
        self.counts = {"requests": 0, "refused": 0, "network_down": 0}

    def run(self):
        run, plan = self.run_, self.run_.plan
        source, target = run.roles["client"], (plan["prod"], plan["prod_port"])
        while not self.stopping.is_set():
            started, error = now(), ""
            self.counts["requests"] += 1
            try:
                status, _ = http_request(source, target, plan["connect_timeout"])
                if status != 200:
                    error = f"status {status}"
            except OSError as failure:
                error = str(failure) or type(failure).__name__
            if error:
                network_ok = any_reachable(source, plan["control_hosts"])
                self.counts["refused" if network_ok else "network_down"] += 1
                run.log.add("client_failed", started, error=error, network_ok=network_ok)
            self.stopping.wait(max(0.0, started + plan["client_interval"] - now()))

    def stop(self):
        self.stopping.set()
        self.join(30)


# --- Attacks ----------------------------------------------------------------------------------------

class SshSession:
    """One SSH connection to the decoy. It stays usable after a block, which stops new
    connections only."""

    def __init__(self, run, role):
        import paramiko                      # only the attacks need it
        self.paramiko, self.run, self.role = paramiko, run, role
        plan = run.plan
        started = now()
        sock = connect(run.roles[role], (plan["ssh_decoy"], plan["ssh_port"]), 10)
        self.port = sock.getsockname()[1]
        run.log.add("contact", started, role=role, service="ssh", src_port=self.port)
        self.transport = paramiko.Transport(sock)
        self.transport.start_client(timeout=30)

    def login(self, user, password):
        started, accepted = now(), True
        try:
            self.transport.auth_password(user, password, fallback=False)
        except self.paramiko.AuthenticationException:
            accepted = False
        self.run.log.add("login", started, role=self.role, src_port=self.port, username=user,
                         password=password, accepted=accepted)
        return accepted

    def shell(self, commands, gap):
        channel = self.transport.open_session(timeout=30)
        channel.get_pty()
        channel.invoke_shell()
        channel.settimeout(2)
        for command in commands:
            time.sleep(gap)
            self.run.log.add("command", role=self.role, src_port=self.port, input=command)
            channel.sendall((command + "\n").encode())
            try:
                while channel.recv(65536):
                    pass
            except socket.timeout:
                pass
        channel.close()

    def close(self):
        self.transport.close()


class Run:
    def __init__(self, plan, roles, folder):
        self.plan, self.roles, self.folder = {**DEFAULTS, **plan}, roles, folder
        self.log = EventLog(os.path.join(folder, "events.jsonl"))
        self.results = []
        self.client = None
        self.guesses = 0

    # Attack steps

    def try_step(self, name, step, *args):
        """An attack step that fails is recorded, not fatal: the summary then shows a gap."""
        try:
            return step(*args)
        except Exception as error:           # paramiko raises many types
            self.log.add("step_failed", step=name, error=f"{type(error).__name__}: {error}")
            return None

    def guess(self, session):
        self.guesses += 1
        mark = hashlib.sha256(f"{self.plan['run_id']}-{self.guesses}".encode()).hexdigest()[:10]
        return session.login("root", f"guess-{mark}")

    def ssh_guesses(self, role, count, gap=None):
        session = SshSession(self, role)
        for i in range(count):
            if i:
                time.sleep(self.plan["guess_gap"] if gap is None else gap)
            self.guess(session)
        return session

    def probe_contact(self, role):
        self.ssh_guesses(role, 1).close()

    def web_contact(self, role):
        target = (self.plan["web_decoy"], self.plan["http_port"])
        self.guesses += 1
        form = urllib.parse.urlencode({"username": "admin", "password": f"guess-{self.guesses}"})
        for method, body in (("GET", ""), ("POST", form)):
            started = now()
            _, port = http_request(self.roles[role], target, 10, method, "/index.html", body)
            self.log.add("contact", started, role=role, service="http", method=method, src_port=port)

    def mysql_contact(self, role):
        started = now()
        port = mysql_contact(self.roles[role], (self.plan["web_decoy"], self.plan["mysql_port"]), 10, "root")
        self.log.add("contact", started, role=role, service="mysql", src_port=port)

    def full_contact(self, role):
        """E2: every decoy service, and more login attempts than the brute-force rule needs."""
        session = self.try_step("ssh", self.ssh_guesses, role, 6)
        self.try_step("http", self.web_contact, role)
        self.try_step("mysql", self.mysql_contact, role)
        if session:
            session.close()

    def break_in(self, role):
        """Low-volume break-in: a few slow guesses, one accepted login, then commands."""
        session = self.ssh_guesses(role, 5, self.plan["slow_guess_gap"])
        time.sleep(self.plan["slow_guess_gap"])
        if not session.login(*self.plan["lure"]):
            raise HarnessError("the decoy refused the lure login")
        session.shell(COMMANDS, self.plan["guess_gap"])
        session.close()

    def sustained(self, role, connections=8, guesses=6):
        """Sustained guessing. All connections open at once, before the fast path can block."""
        sessions = []
        openers = [threading.Thread(target=lambda: sessions.append(self.try_step("ssh", SshSession, self, role)))
                   for _ in range(connections)]
        for opener in openers:
            opener.start()
        for opener in openers:
            opener.join()
        for _ in range(guesses):
            for session in filter(None, sessions):
                self.try_step("guess", self.guess, session)
            time.sleep(self.plan["guess_gap"])
        for session in filter(None, sessions):
            session.close()

    # Measuring

    def wait_reachable(self, role, timeout=5400):
        """A repeat may only start while prod answers the attacker, so no older block is active."""
        deadline, streak = now() + timeout, 0
        while now() < deadline:
            try:
                http_request(self.roles[role], (self.plan["prod"], self.plan["prod_port"]), self.plan["connect_timeout"])
                streak += 1
                if streak == SUCCESSES_TO_UNBLOCK:
                    return
                time.sleep(self.plan["probe_interval"])
            except OSError:
                streak = 0
                time.sleep(self.plan["blocked_interval"])
        raise HarnessError(f"prod does not answer {role}")

    def decoys_blocked(self, role):
        """Tries a new connection to each decoy after the block (A5). None should succeed."""
        decoys = [("ssh", self.plan["ssh_decoy"], self.plan["ssh_port"])]
        if self.plan.get("web_decoy"):
            decoys.append(("http", self.plan["web_decoy"], self.plan["http_port"]))
        blocked = True
        for service, host, port in decoys:
            started = now()
            try:
                with connect(self.roles[role], (host, port), self.plan["connect_timeout"]) as sock:
                    # This counts as a contact like any other, so the log comparison must know it.
                    self.log.add("contact", started, role=role, service=service, src_port=sock.getsockname()[1],
                                 note="decoy still open after the block")
                blocked = False
            except OSError:
                self.log.add("decoy_refused", started, role=role, service=service)
        return blocked

    def contact_and_measure(self, role, attack, timeout, wait_end=True):
        """One attack with the attacker's view of the block around it."""
        self.wait_reachable(role)
        probe = ProdProbe(self, role)
        probe.start()
        time.sleep(self.plan["baseline_seconds"])
        contact = now()
        self.log.add("attack_start", contact, role=role)
        attacker = threading.Thread(target=self.try_step, args=("attack", attack, role), daemon=True)
        attacker.start()
        try:
            blocked = probe.wait_change("blocked", contact, timeout)
            result = {"role": role, "contact": iso(contact), "blocked": blocked and iso(blocked),
                      "seconds_to_block": round(blocked - contact, 2) if blocked else None,
                      "decoys_blocked": self.decoys_blocked(role) if blocked else None}
            attacker.join(300)
            if blocked and wait_end:
                self.follow_block(probe, blocked, result)
            return result
        finally:
            probe.stop()
            self.log.add("probe_end", role=role, **probe.counts)

    def follow_block(self, probe, blocked, result):
        """Waits for the end of the block, then for a quiet period without a new one."""
        result["blocks_after_end"] = 0
        while True:
            end = probe.wait_change("unblocked", blocked, self.plan["unblock_timeout"])
            result["unblocked"] = end and iso(end)
            result["seconds_blocked"] = round(end - blocked, 1) if end else None
            if end is None:
                return
            again = probe.wait_change("blocked", end, self.plan["settle_seconds"])
            if again is None:
                return
            # A late alert blocked the source again. Keep the first block's figures.
            if result["blocks_after_end"] == 0:
                result["first_unblocked"], result["first_seconds_blocked"] = result["unblocked"], result["seconds_blocked"]
            result["blocks_after_end"] += 1
            blocked = again

    # Scenarios

    def e1(self, _):
        return self.contact_and_measure("attacker", self.probe_contact, BLOCK_TIMEOUT["e1"])

    def e2(self, _):
        return self.contact_and_measure("attacker", self.full_contact, BLOCK_TIMEOUT["e2"])

    def e3(self, _):
        time.sleep(self.plan["quiet_seconds"])
        return {}

    def e4a(self, _):
        """The allowlisted client touches a decoy and must stay unblocked."""
        self.wait_reachable("client")
        result = self.contact_and_measure("client", self.probe_contact, self.plan["watch_seconds"])
        return {**result, "passed": result["blocked"] is None}

    def e4b(self, _):
        """With the limit set to one block, the second source must stay unblocked."""
        self.wait_reachable("attacker2")
        first = self.contact_and_measure("attacker", self.probe_contact, BLOCK_TIMEOUT["e4b"], wait_end=False)
        if not first["blocked"]:
            return {"first": first, "passed": False}
        second = self.contact_and_measure("attacker2", self.probe_contact, self.plan["second_watch_seconds"], wait_end=False)
        still = not self.reachable("attacker")
        return {"first": first, "second": second, "first_still_blocked": still,
                "passed": second["blocked"] is None and still}

    def reachable(self, role):
        try:
            http_request(self.roles[role], (self.plan["prod"], self.plan["prod_port"]), self.plan["connect_timeout"])
            return True
        except OSError:
            return False

    def e5(self, _):
        """The labelled sequence. A label says what the script does, not what it causes."""
        phases = []

        def phase(name, label, act):
            started = now()
            self.log.labels["phase"] = name
            self.log.add("phase_start", started, label=label)
            result = act()
            self.log.add("phase_end", label=label)
            phases.append({"phase": name, "label": label, "start": iso(started), "end": iso(now()), **(result or {})})

        def attack(step):
            started = now()
            result = self.contact_and_measure("attacker", step, BLOCK_TIMEOUT["e5"])
            time.sleep(max(0.0, started + self.plan["e5_phase_seconds"] - now()))
            return result

        phase("quiet", "NORMAL", lambda: time.sleep(self.plan["e5_quiet_before"]))
        phase("single contact", "ALERT", lambda: attack(self.probe_contact))
        phase("low-volume break-in", "UNDER_ATTACK", lambda: attack(self.break_in))
        phase("sustained attack", "UNDER_ATTACK", lambda: attack(self.sustained))
        phase("quiet after", "NORMAL", lambda: time.sleep(self.plan["e5_quiet_after"]))
        self.log.labels.pop("phase", None)
        return {"phases": phases}

    # Whole run

    def execute(self):
        scenario = self.plan["scenario"]
        self.log.add("run_start", plan={k: v for k, v in self.plan.items() if k != "upload"},
                     harness_sha256=file_hash(__file__))
        self.client = Client(self)
        self.client.start()
        status = "failed"
        try:
            for repeat in range(1, self.plan["repeats"] + 1):
                self.log.labels = {"repeat": repeat}
                self.log.add("repeat_start")
                result = {"repeat": repeat, **getattr(self, scenario)(repeat)}
                if scenario in LIMITS:
                    seconds = result["seconds_to_block"]
                    result["passed"] = seconds is not None and seconds <= LIMITS[scenario]
                self.results.append(result)
                self.log.add("repeat_end")
                self.save("running")
            status = "finished"
        except Exception as error:
            self.log.add("run_error", error=f"{type(error).__name__}: {error}")
            raise
        finally:
            self.client.stop()
            self.log.labels = {}
            self.log.add("run_end", status=status)
            self.save(status)

    def save(self, status):
        times = sorted(r["seconds_to_block"] for r in self.results if r.get("seconds_to_block") is not None)
        summary = {"run_id": self.plan["run_id"], "scenario": self.plan["scenario"], "status": status,
                   "updated": iso(now()), "client": self.client.counts, "results": self.results}
        if times:
            middle = len(times) // 2
            summary["seconds_to_block"] = {
                "runs": len(times), "min": times[0], "max": times[-1],
                "median": times[middle] if len(times) % 2 else round((times[middle - 1] + times[middle]) / 2, 2)}
        with open(os.path.join(self.folder, "summary.json"), "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)
        if self.plan.get("upload"):
            try:
                upload(self.plan["upload"], self.plan["run_id"], self.folder)
            except (OSError, ValueError, KeyError) as error:      # the files stay on the VM
                self.log.add("upload_failed", error=str(error))


# --- Files --------------------------------------------------------------------------------------------

def file_hash(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def upload(where, run_id, folder):
    query = urllib.parse.urlencode({"api-version": "2018-02-01", "resource": "https://storage.azure.com/"})
    request = urllib.request.Request(f"{IMDS_TOKEN_URL}?{query}", headers={"Metadata": "true"})
    with urllib.request.urlopen(request, timeout=10) as response:
        token = json.load(response)["access_token"]
    for name in ("plan.json", "events.jsonl", "summary.json"):
        with open(os.path.join(folder, name), "rb") as f:
            data = f.read()
        url = f"https://{where['account']}.blob.core.windows.net/{where['container']}/{run_id}/{name}"
        request = urllib.request.Request(url, data=data, method="PUT", headers={
            "Authorization": f"Bearer {token}", "x-ms-version": "2021-08-06",
            "x-ms-blob-type": "BlockBlob", "Content-Type": "application/json"})
        urllib.request.urlopen(request, timeout=60).close()


def check_plan(plan):
    """Refuses a plan that is incomplete or that points anywhere but at single public addresses."""
    scenario = plan.get("scenario")
    if scenario not in ("e1", "e2", "e3", "e4a", "e4b", "e5"):
        raise HarnessError(f"unknown scenario: {scenario}")
    needed = ["run_id", "prod"] + (["ssh_decoy"] if scenario != "e3" else []) + (["web_decoy"] if scenario == "e2" else [])
    for key in needed:
        if not plan.get(key):
            raise HarnessError(f"missing in plan: {key}")
    for key in ("prod", "ssh_decoy", "web_decoy"):
        if plan.get(key) and not (ipaddress.IPv4Address(plan[key]).is_global or plan.get("allow_private")):
            raise HarnessError(f"{key} is not a public address: {plan[key]}")


def main():
    path = sys.argv[1]
    with open(path, encoding="utf-8") as f:
        plan = json.load(f)
    check_plan(plan)
    with open(ROLES_PATH, encoding="utf-8") as f:
        roles = json.load(f)
    for role, address in roles.items():
        if not any_reachable(address, CONTROL_HOSTS):
            raise HarnessError(f"role {role} ({address}) has no internet access")
    Run(plan, roles, os.path.dirname(os.path.abspath(path))).execute()


if __name__ == "__main__":
    try:
        main()
    except (HarnessError, ValueError) as error:
        print(f"harness stopped: {error}", file=sys.stderr)
        sys.exit(1)
