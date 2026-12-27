#!/usr/bin/env python3
"""Gives Cowrie the persona of the VM it runs on (stage 5R, D22).

Stock Cowrie describes a Debian machine that does not exist (user phil, host svr04, a 2009
dmesg). The prod VM runs the same image and size as this decoy, so instead of inventing an
Ubuntu 24.04 machine, this script copies the facts of the real one: kernel, OpenSSH version,
CPU, memory, disks, processes and the file tree. The two stay consistent when Canonical
publishes a new image.

Run once by cloud-init as root, with Cowrie's Python, after Cowrie is installed and before it
starts. It writes, in this order:
  etc/persona.pickle     the fake filesystem ([shell] filesystem)
  etc/persona.json       captured output for the commands in persona_commands.py
  txtcmds/               captured output of commands that Cowrie prints as plain text
  src/cowrie/...         text that Cowrie has fixed in its code (PATCHES)
  etc/cowrie.cfg         the settings that switch all of this on
All inputs are checked before anything is changed. If a step fails, Cowrie still starts, as the
stock persona, because a decoy that looks fake still detects; checks/decoy_check.py shows it.

Everything about this machine that prod does not share (the honeypot, the sensor, the
monitoring agent, the real admin account) is filtered out: see banned_words.
"""

import ipaddress
import json
import os
import pickle
import re
import shutil
import stat
import subprocess
import sys
import time

COWRIE = "/opt/cowrie"
SETUP = "/opt/cowrie-setup"

# Cowrie's filesystem entry: [name, type, uid, gid, size, mode, ctime, contents, target, realfile]
A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_LINK, T_DIR, T_FILE = 0, 1, 2

MAX_ENTRIES = 60000      # a session that writes copies the whole tree, and the VM has 1 GiB
MAX_CONTENT = 64 * 1024  # largest file whose contents are copied


class PersonaError(Exception):
    pass


# --- Hiding what this machine really is -------------------------------------------------

def banned_words(hide):
    return [w.lower() for w in (
        "cowrie", "kippo", "honey", "twistd", "build_persona", "cloud-init modules", "cloud-final",
        "azuremonitor", "azure-monitor", "amacoreagent", "metricsextension", "mdsd",
        "/opt/microsoft", *hide,
    )]


def hidden(text, banned):
    text = text.lower()
    return any(word in text for word in banned)


def clean(text, banned):
    """Drops every line that contains a banned word."""
    return "".join(line for line in text.splitlines(keepends=True) if not hidden(line, banned))


# --- Accounts ---------------------------------------------------------------------------

def lure_accounts(logins):
    """The accounts an attacker can log in to, except root. ubuntu, the image's default
    user, comes first and so gets UID 1000."""
    names = list(dict.fromkeys(entry["username"] for entry in logins))
    return sorted((n for n in names if n != "root"), key=lambda n: n != "ubuntu")


def passwd_file(real, logins, banned):
    accounts = lure_accounts(logins)
    lines = [line for line in clean(real, banned).splitlines()
             if line and (line.split(":")[0] not in accounts or int(line.split(":")[2]) < 1000)]
    taken = {line.split(":")[0] for line in lines}
    new = [n for n in accounts if n not in taken]
    for uid, name in enumerate(new, start=1000):
        gecos = "Ubuntu" if name == "ubuntu" else ""
        lines.append(f"{name}:x:{uid}:{uid}:{gecos}:/home/{name}:/bin/bash")
    return "\n".join(lines) + "\n"


def group_file(real, logins, banned):
    """Group memberships of the hidden admin go to ubuntu, as in the stock image."""
    accounts = lure_accounts(logins)
    lines, taken = [], set()
    for line in real.splitlines():
        if line.count(":") != 3:
            continue
        name, password, gid, members = line.split(":")
        if hidden(name, banned) or name in accounts:
            continue
        kept = []
        for member in filter(None, members.split(",")):
            if hidden(member, banned):
                member = "ubuntu" if "ubuntu" in accounts else None
            if member and member not in kept:
                kept.append(member)
        lines.append(f"{name}:{password}:{gid}:{','.join(kept)}")
        taken.add(name)
    lines += [f"{name}:x:{gid}:" for gid, name in enumerate(accounts, start=1000) if name not in taken]
    return "\n".join(lines) + "\n"


def shadow_file(passwd, logins, hasher, day):
    """Each account's hash is of a password that really works, in case it gets cracked."""
    first = {}
    for entry in logins:
        first.setdefault(entry["username"], entry["password"])
    lines = []
    for line in passwd.splitlines():
        name = line.split(":")[0]
        secret = hasher(first[name]) if name in first else "*"
        lines.append(f"{name}:{secret}:{day}:0:99999:7:::")
    return "\n".join(lines) + "\n"


def yescrypt(password):
    """The hash format of Ubuntu 24.04. The crypt module is in its Python 3.12 (gone in 3.13)."""
    import secrets
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        import crypt
    alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    # 22 characters encode 16 bytes; the last one carries 2 bits, so it must be one of ./01.
    salt = "".join(secrets.choice(alphabet) for _ in range(21)) + secrets.choice("./01")
    hashed = crypt.crypt(password, f"$y$j9T${salt}")
    if not hashed or not hashed.startswith("$y$"):
        raise PersonaError("crypt() did not return a yescrypt hash")
    return hashed


# --- Fake filesystem --------------------------------------------------------------------

def directory(name, mode, uid=0, gid=0, children=None):
    return [name, T_DIR, uid, gid, 4096, stat.S_IFDIR | mode, int(time.time()), children or [], None, None]


def find(tree, path):
    node = tree
    for part in filter(None, path.split("/")):
        if node[A_TYPE] != T_DIR:
            return None
        node = next((c for c in node[A_CONTENTS] if c[A_NAME] == part), None)
        if node is None:
            return None
    return node


def put(tree, path, entry):
    """Adds an entry under path's parent, creating directories and replacing a namesake."""
    parent = tree
    for part in path.strip("/").split("/")[:-1]:
        child = next((c for c in parent[A_CONTENTS] if c[A_NAME] == part), None)
        if child is None or child[A_TYPE] != T_DIR:
            parent[A_CONTENTS] = [c for c in parent[A_CONTENTS] if c is not child]
            child = directory(part, 0o755)
            parent[A_CONTENTS].append(child)
        parent = child
    parent[A_CONTENTS] = [c for c in parent[A_CONTENTS] if c[A_NAME] != entry[A_NAME]] + [entry]


def put_file(tree, path, contents, mode=0o644, uid=0, gid=0):
    old = find(tree, path)
    when = old[A_CTIME] if old else int(time.time())
    put(tree, path, [path.rsplit("/", 1)[-1], T_FILE, uid, gid, len(contents),
                     stat.S_IFREG | mode, when, contents, None, None])


def remove_hidden(node, banned):
    kept = []
    for child in node[A_CONTENTS]:
        body = child[A_CONTENTS]
        if hidden(child[A_NAME], banned) or hidden(child[A_TARGET] or "", banned):
            continue
        if isinstance(body, bytes) and hidden(body.decode("utf-8", "replace"), banned):
            continue
        if child[A_TYPE] == T_DIR:
            remove_hidden(child, banned)
        kept.append(child)
    node[A_CONTENTS] = kept


def count(node):
    if node[A_TYPE] != T_DIR:
        return 1
    return 1 + sum(count(child) for child in node[A_CONTENTS])


# Subtrees listed only down to this point: many entries, nothing an attacker looks for.
PRUNE = [
    "/proc/*", "/sys/*", "/snap/*/*/*", "/home/*", "/tmp/*", "/var/tmp/*", "/opt/*", "/root/.ssh/*",
    "/root/.cache", "/usr/include/*", "/usr/src/*", "/usr/lib/gcc/*", "/usr/lib/modules/*/*/*",
    "/usr/lib/firmware/*", "/usr/lib/python3*/*", "/usr/share/doc/*", "/usr/share/locale/*",
    "/usr/share/man/*/*", "/usr/share/perl*", "/usr/share/python3*", "/usr/share/zoneinfo/*",
    "/usr/share/vim/*/*", "/var/cache/*/*", "/var/lib/apt/lists/*", "/var/lib/cloud/*",
    "/var/lib/dpkg/info/*", "/var/lib/private/*", "/var/lib/snapd/*", "/var/lib/waagent/*",
    "/var/log/journal/*", "/run/*/*", "/dev/disk/*",
    # Not on the prod VM: installed by cloud-init to build Cowrie.
    "/etc/opt/*", "/var/opt/*",
]

PROC_FILES = ["cmdline", "cpuinfo", "devices", "filesystems", "loadavg", "meminfo", "modules",
              "mounts", "partitions", "swaps", "version"]


def readable_config_files():
    """World-readable text files under /etc: an attacker who cats one must not get nothing."""
    found = {"/usr/lib/os-release"}
    for folder, _, names in os.walk("/etc"):
        for name in names:
            path = os.path.join(folder, name)
            info = os.lstat(path)
            if stat.S_ISREG(info.st_mode) and info.st_mode & stat.S_IROTH and info.st_size <= MAX_CONTENT:
                found.add(path)
    return found


def read(path):
    with open(path, "rb") as f:
        return f.read()


def text(path):
    return read(path).decode("utf-8", "replace")


def build_tree(config, facts, banned):
    from cowrie.core.resources import open_data_binary
    from cowrie.scripts import createfs

    createfs.blacklist_files = [f"*{w}*" for w in ("cowrie", "honeysensor", "azuremonitor")] + PRUNE
    createfs.EMBED_PATHS = readable_config_files()
    tree = directory("/", 0o755)
    createfs.recurse("/", "/", tree[A_CONTENTS])

    # /proc and /sys describe running processes and hardware. Keep Cowrie's own /proc skeleton,
    # which it generates /proc/self in, with this machine's values; /sys gets only the DMI names.
    with open_data_binary("fs.pickle") as f:
        put(tree, "/proc", find(pickle.load(f), "/proc"))
    for name in PROC_FILES:
        put_file(tree, f"/proc/{name}", clean(text(f"/proc/{name}"), banned).encode(), 0o444)
    for name in ("sys_vendor", "product_name", "chassis_vendor"):
        source = f"/sys/class/dmi/id/{name}"
        if os.path.exists(source):
            put_file(tree, source, read(source), 0o444)

    logins = config["logins"]
    passwd = passwd_file(text("/etc/passwd"), logins, banned)
    shadow = shadow_file(passwd, logins, yescrypt, int(time.time() // 86400))
    group = group_file(text("/etc/group"), logins, banned)
    put_file(tree, "/etc/passwd", passwd.encode())
    put_file(tree, "/etc/shadow", shadow.encode(), 0o640, gid=42)
    put_file(tree, "/etc/group", group.encode())
    for backup in ("passwd-", "group-", "shadow-", "gshadow-", "subuid-", "subgid-"):
        etc = find(tree, "/etc")
        etc[A_CONTENTS] = [c for c in etc[A_CONTENTS] if c[A_NAME] != backup]
    users = lure_accounts(logins)
    ranges = "".join(f"{u}:{100000 + 65536 * i}:65536\n" for i, u in enumerate(users)).encode()
    put_file(tree, "/etc/subuid", ranges)
    put_file(tree, "/etc/subgid", ranges)

    put_file(tree, "/etc/hostname", (config["hostname"] + "\n").encode())
    put_file(tree, "/etc/motd", facts["motd"].encode())
    # Cowrie sends /etc/issue.net before login. OpenSSH does not by default, and prod does not.
    put_file(tree, "/etc/issue.net", b"")
    # What the decoy does has to agree with what its sshd_config says.
    put_file(tree, "/etc/ssh/sshd_config.d/50-cloud-init.conf",
             b"PasswordAuthentication yes\nPermitRootLogin yes\n", 0o600)
    put(tree, "/etc/mtab", ["mtab", T_LINK, 0, 0, 19, stat.S_IFLNK | 0o777, int(time.time()),
                            [], "/proc/mounts", None])

    skel = {name: read(f"/etc/skel/{name}") for name in (".bashrc", ".profile", ".bash_logout")}
    for uid, user in enumerate(users, start=1000):
        put(tree, f"/home/{user}", directory(user, 0o750, uid, uid))
        for name, contents in skel.items():
            put_file(tree, f"/home/{user}/{name}", contents, 0o644, uid, uid)
    for name in (".bashrc", ".profile"):
        if os.path.exists(f"/root/{name}"):
            put_file(tree, f"/root/{name}", read(f"/root/{name}"))

    remove_hidden(tree, banned)
    entries = count(tree)
    if entries > MAX_ENTRIES:
        raise PersonaError(f"filesystem has {entries} entries, limit {MAX_ENTRIES}")
    return tree


# --- Captured command output --------------------------------------------------------------

def run(*command, timeout=20):
    """Output of a command, or "" if it is missing or fails (lspci on a VM without PCI)."""
    try:
        result = subprocess.run(command, capture_output=True, timeout=timeout, check=False,
                                env={**os.environ, "LC_ALL": "C.UTF-8", "COLUMNS": "200"})
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout.decode("utf-8", "replace")


def process_list(output, banned):
    noise = [*banned, "ps aux", "ps -ef", "cloud-init", "/var/lib/cloud/", "apt-get", "(sd-pam)"]
    return [line for line in output.splitlines() if line and not hidden(line, noise)]


def human(size):
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1000 or unit == "GB":
            return f"{size:.1f} {unit}"
        size /= 1000


def ifconfig_block(name, mac, address, prefix, mtu, received, sent):
    """One interface as net-tools 2.10 (Ubuntu 24.04) prints it."""
    network = ipaddress.ip_interface(f"{address}/{prefix}").network
    if name == "lo":
        head = (f"lo: flags=73<UP,LOOPBACK,RUNNING>  mtu {mtu}\n"
                f"        inet {address}  netmask {network.netmask}\n"
                "        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n"
                "        loop  txqueuelen 1000  (Local Loopback)\n")
    else:
        head = (f"{name}: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu {mtu}\n"
                f"        inet {address}  netmask {network.netmask}  broadcast {network.broadcast_address}\n"
                f"        ether {mac}  txqueuelen 1000  (Ethernet)\n")
    return head + (
        f"        RX packets {received[0]}  bytes {received[1]} ({human(received[1])})\n"
        "        RX errors 0  dropped 0  overruns 0  frame 0\n"
        f"        TX packets {sent[0]}  bytes {sent[1]} ({human(sent[1])})\n"
        "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n")


def interfaces():
    blocks = []
    for link in json.loads(run("ip", "-j", "-s", "addr") or "[]"):
        ipv4 = next((a for a in link["addr_info"] if a["family"] == "inet"), None)
        stats = link.get("stats64", {})
        if ipv4 is None:
            continue
        blocks.append(ifconfig_block(
            link["ifname"], link.get("address", ""), ipv4["local"], ipv4["prefixlen"], link["mtu"],
            *[(stats.get(d, {}).get("packets", 0), stats.get(d, {}).get("bytes", 0)) for d in ("rx", "tx")]))
    return "\n".join(sorted(blocks, key=lambda b: b.startswith("lo:"))) + "\n"


def message_of_the_day(release, kernel, banned):
    """What Ubuntu shows at login: the output of /etc/update-motd.d."""
    motd = clean(run("run-parts", "--lsbsysinit", "/etc/update-motd.d", timeout=60), banned)
    if "Welcome to Ubuntu" not in motd:
        motd = (f"Welcome to {release} (GNU/Linux {kernel} x86_64)\n\n"
                " * Documentation:  https://help.ubuntu.com\n"
                " * Management:     https://landscape.canonical.com\n"
                " * Support:        https://ubuntu.com/pro\n")
    return motd.lstrip("\n").rstrip("\n") + "\n\n"


def collect_facts(config, banned):
    system = os.uname()
    release = re.search(r'^PRETTY_NAME="(.*)"', text("/etc/os-release"), re.M).group(1)
    # ssh -V writes to stderr.
    ssh = subprocess.run(["ssh", "-V"], capture_output=True, text=True, check=True).stderr.strip()
    if not ssh.startswith("OpenSSH_") or not release.startswith("Ubuntu 24.04"):
        raise PersonaError(f"unexpected platform: {release}, {ssh}")
    return {
        "hostname": config["hostname"],
        "release": release,
        "ssh_version": ssh,
        "kernel_release": system.release,
        "kernel_version": system.version,
        "machine": system.machine,
        "uptime": float(text("/proc/uptime").split()[0]),
        "motd": message_of_the_day(release, system.release, banned),
        "ps_aux": process_list(run("ps", "aux", "-ww"), banned),
        "ps_ef": process_list(run("ps", "-ef", "-ww"), banned),
        "ifconfig": interfaces(),
        "ip": {name: clean(run("ip", name), banned) for name in ("addr", "link", "route", "neigh")},
        "lsb_release": run("lsb_release", "-a"),
        "python": run("python3", "--version").strip(),
    }


def text_commands(banned):
    """Path in the fake filesystem -> output, whatever the arguments are."""
    outputs = {
        "/usr/bin/df": run("df", "-h"),
        "/usr/bin/dmesg": run("dmesg"),
        "/usr/bin/hostnamectl": run("hostnamectl"),
        "/usr/bin/lsblk": run("lsblk"),
        "/usr/bin/lscpu": run("lscpu"),
        "/usr/bin/lspci": run("lspci"),
        "/usr/bin/mount": run("mount"),
        "/usr/bin/nproc": run("nproc"),
        "/usr/bin/top": "\n".join(run("top", "-b", "-n", "1", "-w", "120").splitlines()[:30]) + "\n",
        "/usr/bin/getconf": run("getconf", "LONG_BIT"),
    }
    outputs = {path: clean(output, [*banned, "cloud-init"]) for path, output in outputs.items()}
    # An editor cannot be imitated with fixed text; stock Cowrie prints a vim error that gives it away.
    outputs.update({f"/usr/bin/{editor}": "" for editor in ("vi", "vim", "nano")})
    return outputs


# --- Text fixed in Cowrie's code ------------------------------------------------------------
# (file under src/cowrie, exact text, replacement, how often it occurs), checked against the
# pinned cowrie_ref. Replacements are what Ubuntu 24.04 prints.

SERVICES = ("apparmor", "apport", "chrony", "cron", "dbus", "plymouth", "procps", "rsyslog", "ssh",
            "sysstat", "udev", "ufw", "unattended-upgrades", "uuidd", "walinuxagent")

OPENSSH_KEX = ("curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
               "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256")

PATCHES = [
    # Commands replaced by persona_commands.py or by captured text. yum is not on Ubuntu.
    ("commands/__init__.py", '    "ifconfig",\n', "", 1),
    ("commands/__init__.py", '    "lspci",\n', "", 1),
    ("commands/__init__.py", '    "ps",\n    "python",\n', "", 1),
    ("commands/__init__.py", '    "yum",\n', '    "persona_commands",\n', 1),

    # Ubuntu's coreutils prints the machine name three times in uname -a.
    ("commands/uname.py", "            output.append(hardware_platform())",
     "            output.extend([hardware_platform()] * (3 if all(opts.values()) else 1))", 1),

    # ls -l shows the time for recent files and the year for files older than six months.
    ("commands/ls.py", 'time.strftime("%Y-%m-%d %H:%M", ctime)',
     'time.strftime("%b %e %H:%M" if 0 <= time.time() - file[fs.A_CTIME] < 15778476 else "%b %e  %Y", ctime)', 1),

    ("commands/base.py", "GNU bash, version 4.2.37(1)-release", "GNU bash, version 5.2.21(1)-release", 1),

    ("commands/gcc.py", "APP_VERSION = (4, 7, 2)", "APP_VERSION = (13, 3, 0)", 1),
    ("commands/gcc.py", "(Debian {version}-8) {version}\nCopyright (C) 2010",
     "(Ubuntu {version}-6ubuntu2~24.04) {version}\nCopyright (C) 2023", 1),
    ("commands/gcc.py", "/usr/lib/gcc/x86_64-linux-gnu/4.7/lto-wrapper",
     "/usr/libexec/gcc/x86_64-linux-gnu/13/lto-wrapper", 1),
    ("commands/gcc.py", "\\'Debian {version}-5\\'", "\\'Ubuntu {version}-6ubuntu2~24.04\\'", 1),
    ("commands/gcc.py", "gcc version {version} (Debian {version}-5)",
     "gcc version {version} (Ubuntu {version}-6ubuntu2~24.04)", 1),
    ("commands/gcc.py", "APP_VERSION[:2]", "APP_VERSION[:1]", 2),
    ("commands/gcc.py", "--with-arch-32=i586", "--with-arch-32=i686", 1),

    ("commands/busybox.py",
     "BusyBox v1.20.2 (Debian 1:1.20.0-7) multi-call binary.\n"
     "Copyright (C) 1998-2011 Erik Andersen, Rob Landley, Denys Vlasenko\n"
     "and others. Licensed under GPLv2.\nSee source distribution for full notice.\n",
     "BusyBox v1.36.1 (Ubuntu 1:1.36.1-6ubuntu3.1) multi-call binary.\n"
     "BusyBox is copyrighted by many authors between 1998-2015.\n"
     "Licensed under GPLv2. See source distribution for detailed\ncopyright notices.\n", 1),

    ("commands/perl.py", "version 14, subversion 2 (v5.14.2) built for x86_64-linux-thread-multi",
     "version 38, subversion 2 (v5.38.2) built for x86_64-linux-gnu-thread-multi", 1),
    ("commands/perl.py", "Copyright 1987-2014, Larry Wall", "Copyright 1987-2023, Larry Wall", 1),

    ("commands/python.py", 'ver = "Python 2.7.11+"', 'ver = "Python 3.12.3"', 1),
    ("commands/git.py", "git version 2.34.1", "git version 2.43.0", 1),
    ("commands/wget.py", '"1.25.0"', '"1.21.4"', 1),
    ("commands/sudo.py", "version 1.8.5p2", "version 1.9.15p5", 3),
    ("commands/sudo.py", "grammar version 41", "grammar version 50", 1),

    ("commands/apt.py", "apt 1.0.9.8.1 for amd64 compiled on Jun 10 2015 09:42:06", "apt 2.8.3 (amd64)", 2),
    ("commands/apt.py", 'elif self.args[0] == "-v":', 'elif self.args[0] in ("-v", "--version"):', 1),
    ("commands/apt.py", "http://ftp.debian.org stable/main {p} ",
     "http://azure.archive.ubuntu.com/ubuntu noble/universe amd64 {p} amd64 ", 1),
    ("commands/apt.py", "{p} (from .../archives/{p}_{self.packages[p]['version']}_i386.deb) ...",
     "{p} ({self.packages[p]['version']}) ...", 1),

    ("commands/netstat.py", "@/com/ubuntu/upstart", "/run/systemd/notify", 8),
    ("commands/netstat.py", "/var/run/acpid.socket", "/run/systemd/private", 2),
    ("commands/netstat.py", "*:ssh                   *:*    ", "0.0.0.0:22              0.0.0.0:*", 1),

    # The remote end of a fake "ssh somewhere".
    ("commands/ssh.py",
     'f"Linux {self.protocol.hostname} 2.6.26-2-686 #1 SMP Wed Nov 4 20:45:37 \\\n            UTC 2009 i686\\n"',
     'self.fs.file_contents("/etc/motd").decode()', 1),
    ("commands/ssh.py", "from 192.168.9.4", "from 10.0.2.4", 1),

    ("commands/service.py", '        for line in output:\n            self.write(line + "\\n")\n\n    def help',
     f'        output = tuple(f"[ + ]  {{name}}" for name in {SERVICES!r})\n'
     '        for line in output:\n            self.write(line + "\\n")\n\n    def help', 1),

    # A program that exists but is not emulated: stock Cowrie answers "cannot execute binary
    # file: Exec format error" (systemctl, snap ...). Say nothing instead, like a quiet success.
    ("shell/protocol.py", "        if self.fs.isfile(path):\n            # bash names",
     '        if path.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/")) and (\n'
     '            self.fs.isfile(path) and self.fs.file_contents(path)[:4] == b"\\x7fELF"\n'
     '        ):\n            return self.txtcmd(b"")\n\n'
     "        if self.fs.isfile(path):\n            # bash names", 1),

    # Key exchange is not configurable. Offer only what OpenSSH 9.6 offers too; the ones
    # Twisted lacks (sntrup761, group14/16/18 with SHA-2) stay a measurable difference.
    ("ssh/factory.py", "        if not self.primes:\n            ske = ",
     f"        t.supportedKeyExchanges = [\n            k for k in t.supportedKeyExchanges if k.decode() in {OPENSSH_KEX!r}\n        ]\n"
     "        if not self.primes:\n            ske = ", 1),
]


def apply_patches(root, patches):
    """Checks every patch first, so a mismatch (another cowrie_ref) changes nothing."""
    files = {}
    for name, old, new, times in patches:
        path = os.path.join(root, name)
        if path not in files:
            with open(path, encoding="utf-8", newline="") as f:
                files[path] = f.read()
        found = files[path].count(old)
        if found != times:
            raise PersonaError(f"{name}: expected {times} x {old[:60]!r}, found {found}")
        files[path] = files[path].replace(old, new)
    for path, body in files.items():
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(body)


# --- Settings ---------------------------------------------------------------------------------

def cowrie_settings(facts, root):
    """cowrie.cfg. A dollar sign starts an interpolation in Cowrie's parser, so it is doubled."""
    value = {k: v.replace("$", "$$") if isinstance(v, str) else v for k, v in facts.items()}
    return f"""[honeypot]
hostname = {value['hostname']}
txtcmds_path = {root}/txtcmds
# Uptime continues from this VM's real boot, to agree with ps and dmesg.
boot_offset = {int(value['uptime'])}

[shell]
filesystem = {root}/etc/persona.pickle
kernel_version = {value['kernel_release']}
kernel_build_string = {value['kernel_version']}
hardware_platform = {value['machine']}
ssh_version = {value['ssh_version']}

[ssh]
listen_endpoints = tcp:22:interface=0.0.0.0
version = SSH-2.0-{value['ssh_version'].split(',')[0]}
# The part of OpenSSH 9.6's offer that Twisted supports, in OpenSSH's order. ssh-rsa (SHA-1)
# is left out because OpenSSH 9.6 no longer offers it.
public_key_auth = ecdsa-sha2-nistp256,ssh-ed25519
ciphers = aes128-ctr,aes192-ctr,aes256-ctr
macs = hmac-sha2-256,hmac-sha2-512,hmac-sha1
compression = none,zlib@openssh.com
"""


def write(path, body):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(body)


def main():
    config = json.loads(text(f"{SETUP}/persona.json"))
    banned = banned_words(config["hide"])

    # Everything that can fail on bad input comes before the first change.
    facts = collect_facts(config, banned)
    tree = build_tree(config, facts, banned)
    outputs = text_commands(banned)
    for path in [p for p in outputs if find(tree, p) is None]:
        put_file(tree, path, b"", 0o755)
    apply_patches(f"{COWRIE}/src/cowrie", PATCHES)

    shutil.copy(f"{SETUP}/persona_commands.py", f"{COWRIE}/src/cowrie/commands/persona_commands.py")
    write(f"{COWRIE}/etc/persona.pickle", pickle.dumps(tree))
    write(f"{COWRIE}/etc/persona.json", json.dumps(facts).encode())
    for path, output in outputs.items():
        write(f"{COWRIE}/txtcmds{path}", output.encode())
    write(f"{COWRIE}/etc/cowrie.cfg", cowrie_settings(facts, COWRIE).encode())
    print(f"persona: {facts['release']}, {facts['kernel_release']}, {facts['ssh_version']}, "
          f"{count(tree)} filesystem entries")


if __name__ == "__main__":
    try:
        main()
    except PersonaError as error:
        sys.exit(f"persona build failed: {error}")
