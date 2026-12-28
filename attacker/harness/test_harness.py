"""Unit tests for the harness and its control script. Nothing leaves this machine.
Run from attacker/harness: python -m unittest"""

import http.server
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone

import attackctl
import harness

try:
    import paramiko
except ImportError:
    paramiko = None

LOCAL = "127.0.0.1"
IPS = {"attacker": "203.0.113.1", "attacker2": "203.0.113.2", "client": "203.0.113.3"}


class Switch:
    """A local web server that can be closed and opened again, like prod behind a block."""

    def __init__(self):
        class Page(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()

            def log_message(self, *_):
                pass

        self.page, self.port, self.server = Page, 0, None
        self.open()

    def open(self):
        self.server = http.server.ThreadingHTTPServer((LOCAL, self.port), self.page)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Detector(unittest.TestCase):
    def feed(self, detector, results):
        return [c for c in (detector.feed(t, *r) for t, r in enumerate(results)) if c]

    def test_block_is_dated_to_the_first_of_four_failures(self):
        self.assertEqual(self.feed(harness.BlockDetector(), [(True,)] * 2 + [(False,)] * 4), [("blocked", 2)])

    def test_three_failures_are_not_a_block(self):
        self.assertEqual(self.feed(harness.BlockDetector(), [(False,)] * 3 + [(True,)] + [(False,)] * 3), [])

    def test_failures_without_network_do_not_count(self):
        self.assertEqual(self.feed(harness.BlockDetector(), [(False, False)] * 10), [])
        self.assertEqual(self.feed(harness.BlockDetector(), [(False,)] * 3 + [(False, False)] + [(False,)] * 4),
                         [("blocked", 4)])

    def test_block_end_and_second_block(self):
        results = [(False,)] * 6 + [(True,)] * 3 + [(False,)] * 4
        self.assertEqual(self.feed(harness.BlockDetector(), results), [("blocked", 0), ("unblocked", 6), ("blocked", 9)])


class Plans(unittest.TestCase):
    good = {"scenario": "e1", "run_id": "x", "prod": "20.1.2.3", "ssh_decoy": "20.1.2.4"}

    def test_accepts_public_targets(self):
        harness.check_plan(self.good)

    def test_refuses_other_targets(self):
        for change in ({"prod": "10.0.2.4"}, {"prod": "20.0.0.0/8"}, {"ssh_decoy": None}, {"scenario": "e9"}, {"scenario": "e2"}):
            with self.assertRaises((harness.HarnessError, ValueError), msg=str(change)):
                harness.check_plan({**self.good, **change})

    def test_honeynet_settings_follow_the_spec(self):
        e1, e2 = (attackctl.honeynet_settings(s, IPS) for s in ("e1", "e2"))
        self.assertTrue(e1["fast_path_enabled"])
        self.assertFalse(e2["fast_path_enabled"])
        self.assertEqual(e1["posture_block_multipliers"], {"alert": 1, "under_attack": 1})
        self.assertEqual(e1["legit_client_cidrs"], ["203.0.113.3/32"])
        self.assertNotIn("203.0.113.3/32", e1["attacker_source_cidrs"])
        self.assertIn("203.0.113.3/32", attackctl.honeynet_settings("e4a", IPS)["attacker_source_cidrs"])
        self.assertEqual(attackctl.honeynet_settings("e4b", IPS)["max_active_blocks"], 1)

    def test_plan_from_terraform_outputs(self):
        honeynet = {"prod_public_ip": "20.1.2.3", "decoys": {"a": {"role": "ssh", "public_ip": "20.1.2.4"}}}
        when = datetime(2027, 1, 5, 9, 0, tzinfo=timezone.utc)
        plan = attackctl.make_plan("e1", honeynet, {}, 10, when, {"settle_seconds": 60})
        self.assertEqual((plan["run_id"], plan["repeats"], plan["settle_seconds"]), ("e1-20270105-090000", 10, 60))
        with self.assertRaises(attackctl.ControlError):
            attackctl.make_plan("e2", honeynet, {}, 1, when, {})

    def test_start_script_can_be_delayed(self):
        plan = {"run_id": "e1-20270105-090000"}
        self.assertIn("--on-active=15min", attackctl.start_script(plan, b"x", 15))
        self.assertNotIn("--on-active", attackctl.start_script(plan, b"x", 0))


class Packets(unittest.TestCase):
    def test_mysql_login(self):
        packet = harness.mysql_login_packet("root")
        self.assertEqual(int.from_bytes(packet[:3], "little"), len(packet) - 4)
        self.assertEqual(packet[3], 1)
        self.assertEqual(packet[36:41], b"root\0")


class LogComparison(unittest.TestCase):
    def test_finds_missing_contacts_and_logins(self):
        events = [
            {"kind": "contact", "role": "attacker", "service": "ssh", "src_port": 1001},
            {"kind": "contact", "role": "attacker", "service": "http", "src_port": 1002},
            {"kind": "contact", "role": "attacker", "service": "mysql", "src_port": 1003},
            {"kind": "login", "role": "attacker", "username": "root", "password": "guess-a"},
            {"kind": "login", "role": "attacker", "username": "root", "password": "guess-b"},
        ]
        cowrie = [{"eventid": "cowrie.session.connect", "src_ip": "203.0.113.1", "src_port": 1001, "username": "", "password": ""},
                  {"eventid": "cowrie.login.failed", "src_ip": "203.0.113.1", "src_port": None, "username": "root", "password": "guess-a"}]
        canary = [{"logtype": 3000, "src_host": "203.0.113.1", "src_port": 1002, "dst_port": 80},
                  {"logtype": 1001, "src_host": "", "src_port": -1, "dst_port": -1}]
        report = attackctl.compare_logs(events, cowrie, canary, IPS)
        self.assertEqual([e["service"] for e in report["contacts"]["missing"]], ["mysql"])
        self.assertEqual([e["password"] for e in report["logins"]["missing"]], ["guess-b"])


class LocalRun(unittest.TestCase):
    """A whole repeat against local servers; "the block" is the web server going away."""

    def setUp(self):
        self.prod = Switch()
        self.control = socket.create_server((LOCAL, 0))
        self.folder = tempfile.TemporaryDirectory()
        plan = {"run_id": "test", "scenario": "e1", "prod": LOCAL, "ssh_decoy": LOCAL, "allow_private": True,
                "prod_port": self.prod.port, "ssh_port": self.closed_port(), "connect_timeout": 0.3, "probe_interval": 0.02,
                "blocked_interval": 0.02, "client_interval": 0.05, "baseline_seconds": 0.1, "settle_seconds": 0.5,
                "unblock_timeout": 10, "guess_gap": 0.01, "slow_guess_gap": 0.01,
                "control_hosts": [self.control.getsockname()]}
        self.run_ = harness.Run(plan, {role: LOCAL for role in IPS}, self.folder.name)

    def tearDown(self):
        self.run_.log.file.close()
        self.control.close()
        self.prod.close()
        self.folder.cleanup()

    @staticmethod
    def closed_port():
        with socket.create_server((LOCAL, 0)) as s:
            return s.getsockname()[1]

    def events(self, kind):
        with open(os.path.join(self.folder.name, "events.jsonl"), encoding="utf-8") as f:
            return [e for e in map(json.loads, f) if e["kind"] == kind]

    def test_block_and_end_are_measured(self):
        def attack(_):
            time.sleep(0.5)
            self.prod.close()
            threading.Timer(4, self.prod.open).start()

        self.run_.probe_contact = attack
        self.run_.execute()
        with open(os.path.join(self.folder.name, "summary.json"), encoding="utf-8") as f:
            summary = json.load(f)
        result = summary["results"][0]
        self.assertEqual(summary["status"], "finished")
        self.assertTrue(result["passed"])
        self.assertTrue(result["decoys_blocked"])
        self.assertAlmostEqual(result["seconds_to_block"], 0.5, delta=0.6)
        self.assertAlmostEqual(result["seconds_blocked"], 4, delta=1.5)
        self.assertEqual(result["blocks_after_end"], 0)
        self.assertGreater(summary["client"]["refused"], 0)      # this "block" hits the client too

    def test_no_block_is_a_failed_repeat(self):
        self.run_.probe_contact = lambda _: None
        harness.BLOCK_TIMEOUT["e1"], before = 1, harness.BLOCK_TIMEOUT["e1"]
        try:
            self.run_.execute()
        finally:
            harness.BLOCK_TIMEOUT["e1"] = before
        self.assertFalse(self.run_.results[0]["passed"])
        self.assertEqual(self.run_.client.counts["refused"], 0)

    def test_failed_attack_step_is_recorded(self):
        self.run_.try_step("ssh", self.run_.probe_contact, "attacker")
        self.assertEqual(len(self.events("step_failed")), 1)


@unittest.skipUnless(paramiko, "needs paramiko")
class SshAttacks(unittest.TestCase):
    """The SSH attacks against a small local server that accepts one login."""

    def setUp(self):
        LocalRun.setUp(self)
        self.tried, self.typed = [], b""
        key, test = paramiko.RSAKey.generate(2048), self

        class Server(paramiko.ServerInterface):
            def check_auth_password(self, username, password):
                test.tried.append((username, password))
                return paramiko.AUTH_SUCCESSFUL if password == "123456" else paramiko.AUTH_FAILED

            def get_allowed_auths(self, username):
                return "password"

            def check_channel_request(self, kind, chanid):
                return paramiko.OPEN_SUCCEEDED

            def check_channel_pty_request(self, *_):
                return True

            def check_channel_shell_request(self, channel):
                threading.Thread(target=test.read, args=(channel,), daemon=True).start()
                return True

        def serve():
            while True:
                try:
                    sock, _ = self.listener.accept()
                except OSError:
                    return
                transport = paramiko.Transport(sock)
                transport.add_server_key(key)
                transport.start_server(server=Server(), event=threading.Event())

        self.listener = socket.create_server((LOCAL, 0), backlog=20)
        self.run_.plan["ssh_port"] = self.listener.getsockname()[1]
        threading.Thread(target=serve, daemon=True).start()

    closed_port = staticmethod(LocalRun.closed_port)
    events = LocalRun.events

    def tearDown(self):
        self.listener.close()
        LocalRun.tearDown(self)

    def read(self, channel):
        while data := channel.recv(1024):
            self.typed += data

    def test_break_in_stays_below_the_threshold(self):
        self.run_.plan["guess_gap"] = 0
        commands, harness.COMMANDS = harness.COMMANDS, ["id", "uname -a"]
        try:
            self.run_.break_in("attacker")
        finally:
            harness.COMMANDS = commands
        self.assertEqual([e["accepted"] for e in self.events("login")], [False] * 5 + [True])
        self.assertEqual(self.typed, b"id\nuname -a\n")
        self.assertEqual(len(self.events("contact")), 1)

    def test_sustained_attack_uses_unique_passwords(self):
        self.run_.sustained("attacker", connections=4, guesses=3)
        self.assertEqual(len(self.events("contact")), 4)
        self.assertEqual(len(self.events("login")), 12)
        self.assertEqual(len(set(self.tried)), 12)


if __name__ == "__main__":
    unittest.main()
