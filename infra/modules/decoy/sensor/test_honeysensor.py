"""Unit tests for the fast-path sensor (stage 5b, D23). Standard library only:
python -m unittest discover -s infra/modules/decoy/sensor -v
"""

import json
import os
import tempfile
import unittest
import urllib.error

import honeysensor


def connect_line(ip, ts="2026-12-14T10:00:00.000000Z"):
    return json.dumps({"eventid": "cowrie.session.connect", "src_ip": ip, "timestamp": ts}) + "\n"


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class ParseContactTests(unittest.TestCase):
    def test_connect_event_gives_ip_and_time(self):
        self.assertEqual(
            honeysensor.parse_contact(connect_line("198.51.100.10")),
            ("198.51.100.10", "2026-12-14T10:00:00.000000Z"),
        )

    def test_other_events_are_ignored(self):
        line = json.dumps({"eventid": "cowrie.login.failed", "src_ip": "198.51.100.10"})
        self.assertIsNone(honeysensor.parse_contact(line))

    def test_garbage_and_missing_ip_are_ignored(self):
        self.assertIsNone(honeysensor.parse_contact("not json"))
        self.assertIsNone(honeysensor.parse_contact("[1, 2]"))
        self.assertIsNone(honeysensor.parse_contact(json.dumps({"eventid": "cowrie.session.connect"})))


class ReporterTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.calls = []
        self.fail = 0
        honeysensor.log = lambda message: None

        def send(config, tokens, ip, event_time):
            self.calls.append(ip)
            if self.fail:
                self.fail -= 1
                raise urllib.error.URLError("down")
            return 202

        self.reporter = honeysensor.Reporter({"resend_minutes": 60}, None, send=send, clock=self.clock)

    def test_each_ip_is_reported_once_per_block_period(self):
        self.reporter.contact("198.51.100.10", "t1")
        self.reporter.contact("198.51.100.10", "t2")
        self.clock.now += 59 * 60
        self.reporter.contact("198.51.100.10", "t3")
        self.assertEqual(self.calls, ["198.51.100.10"])

    def test_ip_is_reported_again_after_the_block_period(self):
        self.reporter.contact("198.51.100.10", "t1")
        self.clock.now += 61 * 60
        self.reporter.contact("198.51.100.10", "t2")
        self.assertEqual(self.calls, ["198.51.100.10", "198.51.100.10"])

    def test_different_ips_are_reported_separately(self):
        self.reporter.contact("198.51.100.10", "t1")
        self.reporter.contact("198.51.100.11", "t1")
        self.assertEqual(self.calls, ["198.51.100.10", "198.51.100.11"])

    def test_failed_report_is_retried_after_a_delay(self):
        self.fail = 1
        self.reporter.contact("198.51.100.10", "t1")
        self.reporter.flush()  # too early: the retry waits 2 s
        self.assertEqual(len(self.calls), 1)
        self.clock.now += 2
        self.reporter.flush()
        self.assertEqual(len(self.calls), 2)
        self.assertIn("198.51.100.10", self.reporter.sent)

    def test_gives_up_after_max_attempts(self):
        self.fail = 100
        self.reporter.contact("198.51.100.10", "t1")
        for _ in range(honeysensor.MAX_ATTEMPTS + 2):
            self.clock.now += 60
            self.reporter.flush()
        self.assertEqual(len(self.calls), honeysensor.MAX_ATTEMPTS)
        self.assertNotIn("198.51.100.10", self.reporter.pending)
        self.assertNotIn("198.51.100.10", self.reporter.sent)


class FollowTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "cowrie.json")
        self.generators = []

    def tearDown(self):
        for lines in self.generators:
            lines.close()
        self.dir.cleanup()

    def follow(self):
        lines = honeysensor.follow(self.path)
        self.generators.append(lines)
        return lines

    def next_line(self, lines, tries=20):
        for _ in range(tries):
            line = next(lines)
            if line is not None:
                return line
        return None

    def test_skips_old_lines_and_reads_new_ones(self):
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(connect_line("198.51.100.1"))
        lines = self.follow()
        self.assertIsNone(next(lines))
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(connect_line("198.51.100.2"))
        self.assertIn("198.51.100.2", self.next_line(lines))

    @unittest.skipIf(os.name == "nt", "Windows cannot rename a file that is open; the sensor runs on Linux")
    def test_reads_a_rotated_file_from_the_start(self):
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(connect_line("198.51.100.1"))
        lines = self.follow()
        self.assertIsNone(next(lines))
        os.replace(self.path, self.path + ".2026-12-14")
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(connect_line("198.51.100.3"))
        self.assertIn("198.51.100.3", self.next_line(lines))

    def test_waits_for_a_partial_line_to_finish(self):
        open(self.path, "w", encoding="utf-8").close()
        lines = self.follow()
        self.assertIsNone(next(lines))
        full = connect_line("198.51.100.4")
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(full[:20])
        self.assertIsNone(self.next_line(lines, tries=3))
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(full[20:])
        self.assertEqual(self.next_line(lines), full)


if __name__ == "__main__":
    unittest.main()
