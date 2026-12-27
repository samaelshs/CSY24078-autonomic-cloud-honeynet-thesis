"""Commands of the Ubuntu 24.04 persona (stage 5R, D22). build_persona.py copies this file into
Cowrie's commands package on the decoy and adds it to Cowrie's command list, in place of the
stock ps, ifconfig, lspci, python and yum. The output was captured on the decoy itself; only the
lines about the attacker's own session are made up here.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from cowrie.commands.python import Command_python
from cowrie.shell.command import HoneyPotCommand

FACTS = json.loads(Path("etc/persona.json").read_text(encoding="utf-8"))

commands = {}


class Command_ps(HoneyPotCommand):
    def session(self) -> list[tuple[str, int, int, str, str]]:
        """User, PID, parent PID, terminal and command of the processes of this session."""
        user = self.user["username"]
        login = self.protocol.login_pid
        tty = "pts/0" if getattr(self.protocol.terminal, "has_pty", True) else "?"
        return [
            ("root", 1017, 1, "?", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"),
            ("root", login - 60, 1017, "?", f"sshd: {user} [priv]"),
            (user, login, login - 60, "?", f"sshd: {user}@{tty.replace('?', 'notty')}"),
            (user, self.ppid, login, tty, "-bash"),
            (user, self.pid, self.ppid, tty, " ".join(["ps", *self.args])),
        ]

    def call(self) -> None:
        options = "".join(self.args).replace("-", "")
        now = time.strftime("%H:%M")
        if "f" in options and "a" not in options and "u" not in options:
            self.write("\n".join(FACTS["ps_ef"]) + "\n")
            for user, pid, parent, tty, command in self.session():
                self.write(f"{user:<8} {pid:>7} {parent:>7}  0 {now} {tty:<8} 00:00:00 {command}\n")
        elif "a" in options or "u" in options or "x" in options:
            self.write("\n".join(FACTS["ps_aux"]) + "\n")
            for user, pid, _parent, tty, command in self.session():
                size = " 0.0  0.8  14980  8064" if command.startswith("sshd") else " 0.0  0.5   8656  5376"
                state = "R+" if pid == self.pid else "Ss"
                self.write(f"{user:<8} {pid:>7} {size} {tty:<8} {state:<4} {now}   0:00 {command}\n")
        elif "e" in options or "A" in options:
            self.write("    PID TTY          TIME CMD\n")
            for line in FACTS["ps_ef"][1:]:
                field = line.split(None, 7)
                name = field[7].split()[0].rsplit("/", 1)[-1].strip("[]:")[:15]
                self.write(f"{field[1]:>7} {field[5]:<8} {field[6]} {name}\n")
            for _user, pid, _parent, tty, command in self.session():
                self.write(f"{pid:>7} {tty:<8} 00:00:00 {command.split()[0].strip('-:')}\n")
        else:
            self.write("    PID TTY          TIME CMD\n")
            for _user, pid, _parent, tty, command in self.session()[3:]:
                self.write(f"{pid:>7} {tty:<8} 00:00:00 {command.split()[0].strip('-')}\n")


class Command_ifconfig(HoneyPotCommand):
    def call(self) -> None:
        self.write(FACTS["ifconfig"])


class Command_ip(HoneyPotCommand):
    def call(self) -> None:
        words = [a for a in self.args if not a.startswith("-")]
        if not words:
            self.errorWrite("Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n")
            self.exit_code = 255
            return
        # ip accepts any prefix of an object's name: ip a, ip addr, ip address.
        for name, output in FACTS["ip"].items():
            full = {"addr": "address", "neigh": "neighbour"}.get(name, name)
            if full.startswith(words[0]):
                # Changes (ip link set ...) succeed silently.
                if len(words) == 1 or words[1] in ("s", "sh", "show", "l", "list", "ls"):
                    self.write(output)
                return
        self.errorWrite(f'Object "{words[0]}" is unknown, try "ip help".\n')
        self.exit_code = 1


class Command_lsb_release(HoneyPotCommand):
    def call(self) -> None:
        fields = dict(line.split(":\t", 1) for line in FACTS["lsb_release"].splitlines() if ":\t" in line)
        options = "".join(a.lstrip("-") for a in self.args)
        wanted = {"i": "Distributor ID", "d": "Description", "r": "Release", "c": "Codename"}
        chosen = [v for k, v in wanted.items() if k in options or "a" in options]
        if not chosen or "a" in options:
            self.errorWrite("No LSB modules are available.\n")
        for name in chosen:
            value = fields.get(name, "")
            self.write(f"{value}\n" if "s" in options else f"{name}:\t{value}\n")


class Command_python3(Command_python):
    def version(self) -> None:
        self.write(FACTS["python"] + "\n")


for path, command in {
    "/usr/bin/ps": Command_ps,
    "/usr/sbin/ifconfig": Command_ifconfig,
    "/usr/sbin/ip": Command_ip,
    "/usr/bin/lsb_release": Command_lsb_release,
    "/usr/bin/python3": Command_python3,
}.items():
    commands[path] = command
    commands[path.rsplit("/", 1)[-1]] = command
