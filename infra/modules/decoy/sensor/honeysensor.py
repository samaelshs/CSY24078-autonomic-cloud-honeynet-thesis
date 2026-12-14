#!/usr/bin/env python3
"""Fast-path sensor for the SSH decoy (stage 5b, D23).

Follows Cowrie's JSON log and, for each new source IP that completes a TCP connection
(cowrie.session.connect), sends the IP to the fast-path Logic App. That skips log ingestion
and the Sentinel pipeline, which take minutes. The Logic App applies the same guardrails as
the Sentinel playbook (allowlist, block cap, expiry), so the sensor makes no blocking decision.

Authentication: an Entra ID token for the decoy's user-assigned managed identity, taken from
the Instance Metadata Service (IMDS). The identity has no roles; the Logic App's authorization
policy accepts tokens whose subject is that identity. No secret is stored on this machine.

Standard library only. Settings come from /etc/honeysensor/config.json (written by cloud-init).
Logs go to stdout, so they end up in the journal: journalctl -u honeysensor
"""

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CONFIG_PATH = "/etc/honeysensor/config.json"
IMDS_TOKEN_URL = "http://169.254.169.254/metadata/identity/oauth2/token"
POLL_SECONDS = 0.2
MAX_ATTEMPTS = 5
TOKEN_MARGIN_SECONDS = 300


def log(message):
    print(message, flush=True)


def load_config(path=CONFIG_PATH):
    with open(path, encoding="utf-8") as f:
        config = json.load(f)
    for key in ("url", "client_id", "resource", "log_path"):
        if not config.get(key):
            raise ValueError(f"missing setting: {key}")
    config.setdefault("resend_minutes", 60)
    config.setdefault("sensor", os.uname().nodename)
    return config


class TokenSource:
    """Caches the IMDS token and renews it a few minutes before it expires."""

    def __init__(self, client_id, resource):
        self.query = urllib.parse.urlencode(
            {"api-version": "2018-02-01", "resource": resource, "client_id": client_id}
        )
        self.token = None
        self.expires_on = 0

    def get(self):
        if self.token and time.time() < self.expires_on - TOKEN_MARGIN_SECONDS:
            return self.token
        request = urllib.request.Request(
            f"{IMDS_TOKEN_URL}?{self.query}", headers={"Metadata": "true"}
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            body = json.load(response)
        self.token = body["access_token"]
        self.expires_on = int(body["expires_on"])
        return self.token


def parse_contact(line):
    """Returns (ip, event_time) for a cowrie.session.connect line, otherwise None."""
    try:
        event = json.loads(line)
    except ValueError:
        return None
    if not isinstance(event, dict) or event.get("eventid") != "cowrie.session.connect":
        return None
    ip = event.get("src_ip")
    if not isinstance(ip, str) or not ip:
        return None
    return ip, event.get("timestamp", "")


def report(config, tokens, ip, event_time):
    """Posts one contact. Returns the HTTP status; raises on network or auth failure."""
    body = json.dumps(
        {"ip": ip, "eventTime": event_time, "sensor": config["sensor"]}
    ).encode("utf-8")
    request = urllib.request.Request(
        config["url"],
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {tokens.get()}",
        },
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.status


class Reporter:
    """Remembers what was sent, so each IP is reported once per block period, and retries
    failed reports with a growing delay."""

    def __init__(self, config, tokens, send=report, clock=time.monotonic):
        self.config = config
        self.tokens = tokens
        self.send = send
        self.clock = clock
        self.resend_seconds = float(config["resend_minutes"]) * 60
        self.sent = {}      # ip -> time it was last reported
        self.pending = {}   # ip -> (event_time, attempts, next try)

    def contact(self, ip, event_time):
        now = self.clock()
        last = self.sent.get(ip)
        if last is not None and now - last < self.resend_seconds:
            return
        if ip not in self.pending:
            self.pending[ip] = (event_time, 0, now)
        self.flush()

    def flush(self):
        now = self.clock()
        for ip, (event_time, attempts, next_try) in list(self.pending.items()):
            if now < next_try:
                continue
            started = self.clock()
            try:
                status = self.send(self.config, self.tokens, ip, event_time)
            except (urllib.error.URLError, OSError, ValueError, KeyError) as error:
                attempts += 1
                if attempts >= MAX_ATTEMPTS:
                    log(f"giving up on {ip} after {attempts} attempts: {error}")
                    del self.pending[ip]
                else:
                    self.pending[ip] = (event_time, attempts, now + 2 ** attempts)
                    log(f"report of {ip} failed (attempt {attempts}): {error}")
                continue
            del self.pending[ip]
            self.sent[ip] = now
            log(f"reported {ip} (contact {event_time}): HTTP {status} in {self.clock() - started:.2f}s")


def follow(path):
    """Yields lines appended to path. Starts at the end of the file that exists at start-up,
    and reads a rotated or recreated file from its beginning. Yields None when idle."""
    handle = None
    try:
        inode = None
        first_open = True
        buffer = ""
        while True:
            if handle is None:
                try:
                    handle = open(path, encoding="utf-8", errors="replace")
                    inode = os.fstat(handle.fileno()).st_ino
                    if first_open:
                        handle.seek(0, os.SEEK_END)
                    first_open = False
                    buffer = ""
                except FileNotFoundError:
                    first_open = False
                    yield None
                    continue
            chunk = handle.readline()
            if chunk:
                buffer += chunk
                if buffer.endswith("\n"):
                    yield buffer
                    buffer = ""
                continue
            try:
                stat = os.stat(path)
                rotated = stat.st_ino != inode or stat.st_size < handle.tell()
            except FileNotFoundError:
                rotated = True
            if rotated:
                handle.close()
                handle = None
                continue
            yield None
    finally:
        if handle is not None:
            handle.close()


def main():
    config = load_config()
    tokens = TokenSource(config["client_id"], config["resource"])
    reporter = Reporter(config, tokens)
    log(f"following {config['log_path']}, reporting to the fast-path Logic App")
    for line in follow(config["log_path"]):
        if line is None:
            reporter.flush()
            time.sleep(POLL_SECONDS)
            continue
        contact = parse_contact(line)
        if contact:
            reporter.contact(*contact)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
