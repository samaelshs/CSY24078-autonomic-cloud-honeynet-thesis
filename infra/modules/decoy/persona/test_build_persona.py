"""Unit tests for the decoy persona build (stage 5R, D22). Standard library only:
python -m unittest discover -s infra/modules/decoy/persona -v
"""

import configparser
import os
import tempfile
import unittest

import build_persona as bp

HIDE = bp.banned_words(["azureadmin"])

PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
sshd:x:102:65534::/run/sshd:/usr/sbin/nologin
cowrie:x:999:990::/home/cowrie:/usr/sbin/nologin
azureadmin:x:1000:1000:Ubuntu:/home/azureadmin:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
"""

GROUP = """root:x:0:
adm:x:4:syslog,azureadmin
sudo:x:27:azureadmin
cowrie:x:990:
azureadmin:x:1000:
"""

LOGINS = [
    {"username": "root", "password": "123456"},
    {"username": "root", "password": "password"},
    {"username": "ubuntu", "password": "ubuntu"},
    {"username": "test", "password": "test"},
]


class LeakFilterTests(unittest.TestCase):
    def test_lines_with_banned_words_are_dropped(self):
        text = "a\nroot 1 /opt/Cowrie/bin/twistd\nhoneysensor.service\nb\n"
        self.assertEqual(bp.clean(text, HIDE), "a\nb\n")

    def test_the_real_admin_account_is_hidden(self):
        self.assertEqual(bp.clean("x azureadmin y\nok\n", HIDE), "ok\n")

    def test_monitoring_agent_is_hidden(self):
        text = "root 9 /opt/microsoft/azuremonitoragent/bin/agentlauncher\nroot 8 /usr/sbin/cron\n"
        self.assertEqual(bp.clean(text, HIDE), "root 8 /usr/sbin/cron\n")

    def test_the_first_boot_script_is_hidden_from_the_process_list(self):
        ps = ("USER PID COMMAND\nroot 1 /sbin/init\n"
              "root 4946 /bin/sh /var/lib/cloud/instance/scripts/runcmd\n")
        self.assertEqual(bp.process_list(ps, HIDE), ["USER PID COMMAND", "root 1 /sbin/init"])


class AccountTests(unittest.TestCase):
    def test_passwd_keeps_system_accounts_and_adds_the_lure_accounts(self):
        lines = bp.passwd_file(PASSWD, LOGINS, HIDE).splitlines()
        names = [line.split(":")[0] for line in lines]
        self.assertEqual(names, ["root", "daemon", "sshd", "nobody", "ubuntu", "test"])
        self.assertIn("ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash", lines)
        self.assertIn("test:x:1001:1001::/home/test:/bin/bash", lines)

    def test_every_passwd_line_has_seven_fields(self):
        # Cowrie skips lines that do not.
        for line in bp.passwd_file(PASSWD, LOGINS, HIDE).splitlines():
            self.assertEqual(len(line.split(":")), 7)

    def test_group_drops_hidden_members_and_adds_lure_groups(self):
        lines = bp.group_file(GROUP, LOGINS, HIDE).splitlines()
        self.assertIn("adm:x:4:syslog,ubuntu", lines)
        self.assertIn("sudo:x:27:ubuntu", lines)
        self.assertIn("test:x:1001:", lines)
        self.assertFalse([line for line in lines if "azureadmin" in line or "cowrie" in line])

    def test_shadow_hashes_only_accounts_with_a_password(self):
        passwd = bp.passwd_file(PASSWD, LOGINS, HIDE)
        shadow = bp.shadow_file(passwd, LOGINS, lambda p: f"HASH({p})", day=20000)
        self.assertIn("root:HASH(123456):20000:0:99999:7:::", shadow)
        self.assertIn("ubuntu:HASH(ubuntu):20000:0:99999:7:::", shadow)
        self.assertIn("daemon:*:20000:0:99999:7:::", shadow)


class TreeTests(unittest.TestCase):
    def setUp(self):
        self.tree = bp.directory("/", 0o755)

    def test_put_file_creates_parents_and_is_found_again(self):
        bp.put_file(self.tree, "/etc/issue", b"Ubuntu\n")
        node = bp.find(self.tree, "/etc/issue")
        self.assertEqual((node[bp.A_CONTENTS], node[bp.A_SIZE]), (b"Ubuntu\n", 7))
        self.assertEqual(bp.find(self.tree, "/etc")[bp.A_TYPE], bp.T_DIR)

    def test_put_file_replaces_an_existing_entry(self):
        bp.put_file(self.tree, "/etc/issue", b"Debian\n")
        bp.put_file(self.tree, "/etc/issue", b"Ubuntu\n")
        self.assertEqual(len(bp.find(self.tree, "/etc")[bp.A_CONTENTS]), 1)
        self.assertEqual(bp.find(self.tree, "/etc/issue")[bp.A_CONTENTS], b"Ubuntu\n")

    def test_remove_hidden_drops_names_and_contents(self):
        bp.put_file(self.tree, "/opt/cowrie/x", b"")
        bp.put_file(self.tree, "/etc/passwd-", b"azureadmin:x:1000\n")
        bp.put_file(self.tree, "/etc/fine", b"fine\n")
        bp.remove_hidden(self.tree, HIDE)
        self.assertIsNone(bp.find(self.tree, "/opt/cowrie"))
        self.assertIsNone(bp.find(self.tree, "/etc/passwd-"))
        self.assertIsNotNone(bp.find(self.tree, "/etc/fine"))


class ConfigTests(unittest.TestCase):
    def persona_cfg(self):
        return bp.cowrie_settings(
            {
                "hostname": "srv-jump01",
                "ssh_version": "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024",
                "kernel_release": "6.14.0-1017-azure",
                "kernel_version": "#17~24.04.1-Ubuntu SMP $x",
                "machine": "x86_64",
                "uptime": 321.9,
            },
            "/opt/cowrie",
        )

    def test_settings_survive_cowries_config_parser(self):
        parser = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
        parser.read_string(self.persona_cfg())
        self.assertEqual(parser.get("ssh", "version"), "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20")
        self.assertEqual(parser.get("shell", "kernel_version"), "6.14.0-1017-azure")
        self.assertEqual(parser.get("shell", "kernel_build_string"), "#17~24.04.1-Ubuntu SMP $x")
        self.assertEqual(parser.get("honeypot", "boot_offset"), "321")
        self.assertEqual(parser.get("ssh", "listen_endpoints"), "tcp:22:interface=0.0.0.0")

    def test_ssh_offer_only_holds_what_openssh_9_6_offers(self):
        parser = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
        parser.read_string(self.persona_cfg())
        for weak in ("cbc", "cast128", "md5", "sha2-384"):
            self.assertNotIn(weak, parser.get("ssh", "ciphers") + parser.get("ssh", "macs"))
        self.assertNotIn("ssh-rsa", parser.get("ssh", "public_key_auth"))


class PatchTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "a.py")
        with open(self.path, "w", encoding="utf-8", newline="") as f:
            f.write("one two two\n")

    def read(self):
        with open(self.path, encoding="utf-8") as f:
            return f.read()

    def test_replaces_every_occurrence(self):
        bp.apply_patches(self.dir.name, [("a.py", "two", "2", 2)])
        self.assertEqual(self.read(), "one 2 2\n")

    def test_nothing_is_written_when_any_patch_does_not_match(self):
        with self.assertRaises(bp.PersonaError):
            bp.apply_patches(self.dir.name, [("a.py", "one", "1", 1), ("a.py", "missing", "", 1)])
        self.assertEqual(self.read(), "one two two\n")

    def test_an_unexpected_count_is_an_error(self):
        with self.assertRaises(bp.PersonaError):
            bp.apply_patches(self.dir.name, [("a.py", "two", "2", 1)])

    @unittest.skipUnless(os.environ.get("COWRIE_CHECKOUT"), "set COWRIE_CHECKOUT to a Cowrie clone at cowrie_ref")
    def test_every_patch_fits_the_pinned_cowrie(self):
        # Run this before changing cowrie_ref.
        for name, old, _new, times in bp.PATCHES:
            with open(os.path.join(os.environ["COWRIE_CHECKOUT"], "src", "cowrie", name), encoding="utf-8") as f:
                self.assertEqual(f.read().count(old), times, f"{name}: {old[:60]!r}")


class OutputTests(unittest.TestCase):
    def test_process_list_hides_the_honeypot_and_the_setup(self):
        ps = (
            "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
            "root           1  0.0  1.3  22000 13000 ?        Ss   10:00   0:02 /sbin/init\n"
            "root         900  0.0  1.3  22000 13000 ?        Ss   10:00   0:02 /usr/bin/python3 /usr/bin/cloud-init modules --mode=final\n"
            "root         950  0.0  1.3  22000 13000 ?        S    10:00   0:02 python /opt/cowrie-setup/build_persona.py\n"
        )
        lines = bp.process_list(ps, HIDE)
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[1].endswith("/sbin/init"))

    def test_ifconfig_uses_the_current_layout(self):
        text = bp.ifconfig_block("eth0", "00:0d:3a:11:22:33", "10.0.1.4", 24, 1500, (10, 2048), (5, 1000))
        self.assertTrue(text.startswith("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"))
        self.assertIn("inet 10.0.1.4  netmask 255.255.255.0  broadcast 10.0.1.255", text)
        self.assertIn("RX packets 10  bytes 2048 (2.0 KB)", text)


if __name__ == "__main__":
    unittest.main()
