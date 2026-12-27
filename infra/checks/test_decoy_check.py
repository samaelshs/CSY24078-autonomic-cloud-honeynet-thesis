"""Unit tests for decoy_check.py. Standard library only:
python -m unittest discover -s infra/checks -v
"""

import os
import subprocess
import unittest
from unittest import mock

import decoy_check as dc

SSH_DEBUG = """debug1: Remote protocol version 2.0, remote software version OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
debug2: local client KEXINIT proposal
debug2: KEX algorithms: client-only
debug2: ciphers stoc: client-only
debug2: peer server KEXINIT proposal
debug2: KEX algorithms: curve25519-sha256,ecdh-sha2-nistp256,ext-info-s
debug2: host key algorithms: rsa-sha2-512,ssh-ed25519
debug2: ciphers ctos: aes128-ctr
debug2: ciphers stoc: aes128-ctr,aes256-ctr
debug2: MACs ctos: hmac-sha2-256
debug2: MACs stoc: hmac-sha2-256
debug2: compression stoc: none,zlib@openssh.com
debug1: Authentications that can continue: publickey,password
debug1: Authentications that can continue: publickey
"""


class FingerprintTests(unittest.TestCase):
    def test_reads_the_server_side_only(self):
        found = dc.parse_fingerprint(SSH_DEBUG)
        self.assertEqual(found["version"], ["OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"])
        self.assertEqual(found["key exchange"], ["curve25519-sha256", "ecdh-sha2-nistp256", "ext-info-s"])
        self.assertEqual(found["ciphers"], ["aes128-ctr", "aes256-ctr"])
        self.assertEqual(found["login methods"], ["publickey", "password"])

    def test_reads_the_host_facts_of_ssh_facts_sh(self):
        found = dc.parse_fingerprint("fact os: Ubuntu 24.04.5 LTS\nfact cpus: 2\n" + SSH_DEBUG)
        self.assertEqual(found["os"], ["Ubuntu 24.04.5 LTS"])
        self.assertEqual(found["cpus"], ["2"])

    def test_unreachable_server_is_an_error(self):
        with self.assertRaises(dc.CheckError):
            dc.parse_fingerprint("ssh: connect to host x port 22: Connection refused\n")

    def test_comparison_lists_both_directions(self):
        decoy = {"ciphers": ["aes128-ctr", "3des-cbc"], "version": ["a"]}
        prod = {"ciphers": ["aes128-ctr", "chacha20"], "version": ["a"]}
        rows = {row["field"]: row for row in dc.compare(decoy, prod)}
        self.assertEqual(rows["ciphers"]["only on decoy"], ["3des-cbc"])
        self.assertEqual(rows["ciphers"]["only on prod"], ["chacha20"])
        self.assertFalse(rows["ciphers"]["same"])
        self.assertTrue(rows["version"]["same"])

    def test_same_algorithms_in_another_order_are_not_the_same(self):
        rows = dc.compare({"macs": ["a", "b"]}, {"macs": ["b", "a"]})
        self.assertFalse(rows[0]["same"])


class SshTests(unittest.TestCase):
    def test_known_hosts_are_temporary_and_never_reused(self):
        done = subprocess.CompletedProcess([], 0, b"", b"")
        with mock.patch.object(dc.subprocess, "run", return_value=done) as run:
            dc.ssh(("root@decoy", 22))
            dc.ssh(("root@decoy", 22))
        folders = [call.kwargs["cwd"] for call in run.call_args_list]
        self.assertNotEqual(folders[0], folders[1])
        self.assertFalse(os.path.exists(folders[0]))
        self.assertIn("UserKnownHostsFile=known_hosts", run.call_args.args[0])


class TraceTests(unittest.TestCase):
    def test_output_is_split_per_command(self):
        text = f"noise\n{dc.MARK}0\nfirst\nline\n{dc.MARK}1\n{dc.MARK}2\nlast\n"
        self.assertEqual(dc.split_output(text, 3), ["first\nline\n", "", "last\n"])

    def test_missing_output_is_an_error(self):
        with self.assertRaises(dc.CheckError):
            dc.split_output(f"{dc.MARK}0\nx\n", 2)

    def test_a_trace_fails(self):
        self.assertFalse(dc.judge("cat /etc/issue\nDebian", trace="Debian", expect=""))

    def test_empty_output_does_not_pass_when_something_is_expected(self):
        self.assertFalse(dc.judge("", trace="Debian", expect="Ubuntu"))

    def test_clean_output_passes(self):
        self.assertTrue(dc.judge("Ubuntu 24.04", trace="Debian", expect="Ubuntu"))

    def test_checks_have_unique_names(self):
        names = [check[0] for check in dc.TRACES]
        self.assertEqual(len(names), len(set(names)))


if __name__ == "__main__":
    unittest.main()
