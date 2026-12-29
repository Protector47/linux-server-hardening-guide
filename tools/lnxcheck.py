#!/usr/bin/env python3
"""Offline, read-only checks for Linux server configuration files.

Reads only the files or root directory given on the command line.
Does not run commands, open network connections, or change files.
"""

from __future__ import annotations

import argparse
import configparser
import fnmatch
import json
import os
import re
import stat
import sys
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath

VERSION = "1.0.0"
MAX_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 16
SEVERITIES = ("critical", "high", "medium", "low", "info")
RANK = {name: i for i, name in enumerate(SEVERITIES)}

# rule id -> (control id, short title)
RULES = {
    "SSH-ROOT": ("LNX-09", "Direct root login over SSH"),
    "SSH-AUTH": ("LNX-10", "SSH authentication methods"),
    "SSH-ACCESS": ("LNX-11", "SSH user and group restrictions"),
    "SSH-FORWARD": ("LNX-12", "SSH forwarding"),
    "SSH-LIMITS": ("LNX-13", "SSH authentication and session limits"),
    "SSH-LEGACY": ("LNX-14", "SSH host-based or empty authentication"),
    "SSH-ALGORITHMS": ("LNX-15", "SSH algorithms"),
    "SSH-LOG": ("LNX-16", "SSH logging level"),
    "SUDO-GRANT": ("LNX-05", "Broad sudo grant"),
    "SUDO-AUTH": ("LNX-06", "Sudo authentication or environment"),
    "FS-TMP": ("LNX-22", "Separate temporary filesystem"),
    "FS-MOUNT": ("LNX-23", "Temporary filesystem mount options"),
    "FS-PERM": ("LNX-24", "Sensitive file permissions"),
    "KERN-INFO": ("LNX-28", "Kernel address and memory protections"),
    "KERN-PTRACE": ("LNX-29", "Process tracing and core dumps"),
    "KERN-ROUTING": ("LNX-30", "ICMP redirects and source routing"),
    "KERN-NETWORK": ("LNX-31", "Reverse path filtering and SYN cookies"),
    "KERN-FORWARD": ("LNX-32", "IP forwarding"),
    "ACCT-UID": ("LNX-02", "Unexpected UID 0 account"),
    "ACCT-EMPTY": ("LNX-03", "Account with an empty password"),
    "LOG-JOURNAL": ("LNX-39", "Persistent journal storage"),
    "LOG-RETENTION": ("LNX-40", "Journal retention limits"),
    "AUDIT-RULES": ("LNX-43", "Audit rule coverage"),
    "PARSE": ("", "Configuration could not be fully interpreted"),
}


class InputError(Exception):
    """An input path or file cannot be read safely."""


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    file: str
    line: int = 0
    control: str = ""

    def __post_init__(self) -> None:
        self.control = RULES[self.rule][0]


@dataclass(frozen=True)
class Setting:
    value: str
    file: str
    line: int


def read_text(path: Path) -> str:
    try:
        info = path.stat()
    except OSError as exc:
        raise InputError(f"{path}: cannot read: {exc.strerror}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise InputError(f"{path}: not a regular file")
    if info.st_size > MAX_BYTES:
        raise InputError(f"{path}: larger than {MAX_BYTES} bytes")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise InputError(f"{path}: cannot read: {exc.strerror}") from exc
    if len(data) > MAX_BYTES:
        raise InputError(f"{path}: larger than {MAX_BYTES} bytes")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputError(f"{path}: not valid UTF-8") from exc


class Scope:
    """Resolve configuration includes without leaving the selected directory."""

    def __init__(self, base: Path):
        self.base = base.resolve()

    def resolve(self, path: Path) -> Path:
        # Walk components so absolute symlinks are interpreted inside the root.
        root = self.base
        try:
            relative = path.relative_to(root)
        except ValueError:
            try:
                relative = Path(os.path.abspath(path)).relative_to(root)
            except ValueError as exc:
                raise InputError(f"{path}: path is outside {root}") from exc
        parts = list(relative.parts)
        current = root
        links = 0
        while parts:
            part = parts.pop(0)
            if part in ("", "."):
                continue
            if part == "..":
                if current == root:
                    raise InputError(f"{path}: path leaves {root}")
                current = current.parent
                continue
            candidate = current / part
            if candidate.is_symlink():
                links += 1
                if links > 40:
                    raise InputError(f"{path}: too many symbolic links")
                target = os.readlink(candidate)
                if os.path.isabs(target):
                    if root == Path("/"):
                        current = root
                    else:
                        # An absolute link in a copied filesystem refers to that
                        # filesystem's root, not to the machine running the checker.
                        current = root
                parts = list(PurePosixPath(target).parts[1:] if os.path.isabs(target)
                             else PurePosixPath(target).parts) + parts
            else:
                current = candidate
        return current

    def system(self, name: str) -> Path:
        return self.resolve(self.base / name.lstrip("/"))

    def exists(self, name: str) -> bool:
        return self.system(name).is_file()


class Report:
    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self.files: list[str] = []

    def add(self, rule: str, severity: str, message: str, file: str | Path, line: int = 0) -> None:
        finding = Finding(rule, severity, message, str(file), line)
        if finding not in self.findings:
            self.findings.append(finding)

    def at(self, rule: str, severity: str, message: str, setting: Setting) -> None:
        self.add(rule, severity, message, setting.file, setting.line)

    def load(self, path: Path) -> str:
        text = read_text(path)
        name = str(path)
        if name not in self.files:
            self.files.append(name)
        return text

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (RANK[f.severity], f.control, f.file, f.line, f.rule, f.message))


def logical_lines(text: str):
    """Join backslash continuations and keep the first physical line number."""
    buf = ""
    start = 1
    for number, line in enumerate(text.splitlines(), 1):
        if not buf:
            start = number
        if line.rstrip().endswith("\\") and not line.lstrip().startswith("#"):
            buf += line.rstrip()[:-1] + " "
            continue
        yield start, buf + line
        buf = ""
    if buf:
        yield start, buf


# ---------------------------------------------------------------- SSH

SSH_ALIASES = {"challengeresponseauthentication": "kbdinteractiveauthentication"}

SSH_EXPECTED = [
    # keyword, expected, default, rule, severity
    ("permitrootlogin", "no", "prohibit-password", "SSH-ROOT", "high"),
    ("passwordauthentication", "no", "yes", "SSH-AUTH", "high"),
    ("kbdinteractiveauthentication", "no", "yes", "SSH-AUTH", "high"),
    ("pubkeyauthentication", "yes", "yes", "SSH-AUTH", "high"),
    ("x11forwarding", "no", "no", "SSH-FORWARD", "low"),
    ("allowagentforwarding", "no", "yes", "SSH-FORWARD", "medium"),
    ("allowtcpforwarding", "no", "yes", "SSH-FORWARD", "medium"),
    ("gatewayports", "no", "no", "SSH-FORWARD", "high"),
    ("permittunnel", "no", "no", "SSH-FORWARD", "medium"),
    ("permituserenvironment", "no", "no", "SSH-FORWARD", "high"),
    ("hostbasedauthentication", "no", "no", "SSH-LEGACY", "high"),
    ("permitemptypasswords", "no", "no", "SSH-LEGACY", "critical"),
    ("ignorerhosts", "yes", "yes", "SSH-LEGACY", "medium"),
    ("strictmodes", "yes", "yes", "SSH-LEGACY", "high"),
]

WEAK_ALGORITHMS = re.compile(
    r"(^diffie-hellman-group1-|^diffie-hellman-group14-sha1$|diffie-hellman-group-exchange-sha1$"
    r"|-cbc$|^3des|^arcfour|^blowfish|^cast128|^hmac-md5|^hmac-sha1$|^hmac-sha1-96$"
    r"|^umac-64@|^none$|^ssh-dss$)",
    re.I,
)


def split_ssh_line(line: str) -> tuple[str, str] | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    match = re.match(r'^"?([A-Za-z][A-Za-z0-9]*)"?\s*(?:=\s*|\s+)(.*)$', line)
    if not match:
        return ("", line)
    key = match.group(1).lower()
    value = match.group(2).strip()

    # Remove an unquoted inline comment and surrounding quotes.
    out = []
    quoted = False
    for ch in value:
        if ch == '"':
            quoted = not quoted
            continue
        if ch == "#" and not quoted and (not out or out[-1].isspace()):
            break
        out.append(ch)
    return SSH_ALIASES.get(key, key), "".join(out).strip()


def parse_ssh_time(value: str) -> int | None:
    if re.fullmatch(r"\d+", value):
        return int(value)
    pieces = re.findall(r"(\d+)([wdhms])", value.lower())
    if not pieces or "".join(a + b for a, b in pieces) != value.lower():
        return None
    units = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
    return sum(int(a) * units[b] for a, b in pieces)


def glob_scope(scope: Scope, pattern: str) -> list[Path]:
    """Expand a pattern relative to scope.base, component by component."""
    parts = [p for p in PurePosixPath(pattern).parts if p not in ("/", "")]
    current = [scope.base]
    for part in parts:
        following: list[Path] = []
        for base in current:
            if any(c in part for c in "*?["):
                resolved = scope.resolve(base)
                if not resolved.is_dir():
                    continue
                try:
                    entries = sorted(resolved.iterdir(), key=lambda p: p.name)
                except OSError as exc:
                    raise InputError(f"{resolved}: cannot list: {exc.strerror}") from exc
                for entry in entries:
                    if entry.name.startswith(".") and not part.startswith("."):
                        continue
                    if fnmatch.fnmatchcase(entry.name, part):
                        following.append(scope.resolve(entry))
            else:
                following.append(scope.resolve(base / part))
        current = following
    result = []
    for item in current:
        if item.is_file() and item not in result:
            result.append(item)
    return sorted(result, key=str)


@dataclass
class MatchBlock:
    condition: str
    file: str
    line: int
    settings: dict


def check_sshd(report: Report, path: Path, root: Path | None = None) -> None:
    path = path.resolve() if root is None else path
    inferred_include_base = None

    if root is not None:
        scope = Scope(root)
        ssh_dir = "/etc/ssh"
    else:
        absolute = path.absolute()
        inferred = None
        if absolute.name == "sshd_config" and absolute.parent.name == "ssh" and absolute.parent.parent.name == "etc":
            inferred = absolute.parents[2]
        if inferred is not None:
            scope = Scope(inferred)
            ssh_dir = "/etc/ssh"
        else:
            # A standalone file may include files below its own directory.
            scope = Scope(absolute.parent)
            ssh_dir = "/"
            inferred_include_base = absolute.parent

    global_settings: dict[str, Setting] = {}
    blocks: list[MatchBlock] = []
    state: dict = {"block": None}

    def include_paths(pattern: str, source: Path, line: int) -> list[Path]:
        if pattern.startswith("/"):
            if inferred_include_base is not None:
                report.add("PARSE", "medium",
                           f"absolute Include {pattern} was not followed; use --root to check a full configuration tree",
                           source, line)
                return []
            return glob_scope(scope, pattern)
        prefix = "" if ssh_dir == "/" else ssh_dir.strip("/") + "/"
        return glob_scope(scope, prefix + pattern)

    def parse(file: Path, stack: tuple[Path, ...]) -> None:
        canonical = file.resolve()
        if canonical in stack:
            report.add("PARSE", "high", "Include cycle detected; stopped reading this branch", file)
            return
        if len(stack) >= MAX_DEPTH:
            report.add("PARSE", "high", "Include nesting is too deep; stopped reading this branch", file)
            return
        stack = stack + (canonical,)
        outer = state["block"]
        for line_no, raw in enumerate(report.load(file).splitlines(), 1):
            parsed = split_ssh_line(raw)
            if parsed is None:
                continue
            key, value = parsed
            if not key or not value:
                report.add("PARSE", "medium", "line is not a valid sshd setting", file, line_no)
                continue
            if key == "match":
                block = MatchBlock(value, str(file), line_no, {})
                blocks.append(block)
                state["block"] = block
                continue
            if key == "include":
                for pattern in value.split():
                    for included in include_paths(pattern, file, line_no):
                        before = state["block"]
                        parse(included, stack)
                        state["block"] = before
                continue
            target = state["block"].settings if state["block"] is not None else global_settings
            if key not in target:
                target[key] = Setting(value, str(file), line_no)
        state["block"] = outer

    parse(path, ())
    evaluate_ssh(report, global_settings, str(path), None)
    for block in blocks:
        merged = dict(global_settings)
        merged.update(block.settings)
        evaluate_ssh(report, merged, str(path), block)


def evaluate_ssh(report: Report, settings: dict[str, Setting], main: str, block: MatchBlock | None) -> None:
    def relevant(*keys: str) -> bool:
        return block is None or any(k in block.settings for k in keys)

    def get(key: str, default: str) -> Setting:
        if key in settings:
            return settings[key]
        if block is not None:
            return Setting(default, block.file, block.line)
        return Setting(default, main, 0)

    def emit(rule: str, severity: str, key: str, setting: Setting, message: str | None = None) -> None:
        text = message or ""
        if key not in settings:
            text += " (not set; OpenSSH default assumed)"
        if block is not None:
            text = f"Match {block.condition}: {text}"
        location = setting
        if block is not None and key not in block.settings:
            location = Setting(setting.value, block.file, block.line)
        report.at(rule, severity, text, location)

    disabled = get("disableforwarding", "no").value.lower() == "yes"
    forwarding_overridden = {"x11forwarding", "allowagentforwarding", "allowtcpforwarding",
                             "gatewayports", "permittunnel"}

    for key, expected, default, rule, severity in SSH_EXPECTED:
        if not relevant(key, *(("disableforwarding",) if key in forwarding_overridden else ())):
            continue
        setting = get(key, default)
        value = setting.value.lower()
        if disabled and key in forwarding_overridden:
            continue
        if value != expected:
            sev = severity
            if key == "permitrootlogin" and value in ("prohibit-password", "without-password", "forced-commands-only"):
                sev = "medium"
            # In a Match block, report only when the combined result differs.
            emit(rule, sev, key, setting, f"{key} is {value}; expected {expected}")

    if relevant("allowusers", "allowgroups"):
        users = settings.get("allowusers")
        groups = settings.get("allowgroups")
        if users is None and groups is None:
            emit("SSH-ACCESS", "medium", "allowgroups", get("allowgroups", ""),
                 "neither AllowGroups nor AllowUsers is set")
        else:
            for key in ("allowusers", "allowgroups"):
                setting = settings.get(key)
                if setting and any(token in ("*", "!root") or token.startswith("*@") for token in setting.value.split()):
                    emit("SSH-ACCESS", "medium", key, setting, f"{key} contains a broad pattern: {setting.value}")

    if relevant("maxauthtries"):
        setting = get("maxauthtries", "6")
        if not setting.value.isdigit():
            emit("PARSE", "medium", "maxauthtries", setting, f"invalid MaxAuthTries value: {setting.value}")
        elif int(setting.value) > 4 or int(setting.value) < 1:
            emit("SSH-LIMITS", "medium", "maxauthtries", setting,
                 f"MaxAuthTries is {setting.value}; expected 1 to 4")

    if relevant("logingracetime"):
        setting = get("logingracetime", "120")
        seconds = parse_ssh_time(setting.value)
        if seconds is None:
            emit("PARSE", "medium", "logingracetime", setting, f"invalid LoginGraceTime value: {setting.value}")
        elif seconds == 0 or seconds > 60:
            emit("SSH-LIMITS", "low", "logingracetime", setting,
                 f"LoginGraceTime is {setting.value}; expected 1 to 60 seconds")

    if relevant("clientaliveinterval"):
        setting = get("clientaliveinterval", "0")
        seconds = parse_ssh_time(setting.value)
        if seconds is None:
            emit("PARSE", "medium", "clientaliveinterval", setting,
                 f"invalid ClientAliveInterval value: {setting.value}")
        elif seconds == 0 or seconds > 600:
            emit("SSH-LIMITS", "low", "clientaliveinterval", setting,
                 f"ClientAliveInterval is {setting.value}; expected 1 to 600 seconds")

    for key in ("ciphers", "macs", "kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms",
                "pubkeyacceptedkeytypes"):
        if not relevant(key) or key not in settings:
            continue
        setting = settings[key]
        value = setting.value
        if value.startswith("-"):
            # A removal list only removes algorithms from the defaults.
            continue
        weak = []
        for algorithm in value.lstrip("+^").split(","):
            algorithm = algorithm.strip()
            if WEAK_ALGORITHMS.search(algorithm):
                weak.append(algorithm)
        if weak:
            emit("SSH-ALGORITHMS", "high", key, setting, f"{key} enables weak algorithms: {', '.join(weak)}")

    if relevant("loglevel"):
        setting = get("loglevel", "INFO")
        value = setting.value.upper()
        if value in ("QUIET", "FATAL", "ERROR"):
            emit("SSH-LOG", "medium", "loglevel", setting, f"LogLevel is {setting.value}; expected VERBOSE")
        elif value == "INFO":
            emit("SSH-LOG", "low", "loglevel", setting, "LogLevel is INFO; expected VERBOSE to record key fingerprints")
        elif value.startswith("DEBUG"):
            emit("SSH-LOG", "low", "loglevel", setting,
                 f"LogLevel is {setting.value}; debug logging can record sensitive data")


# ---------------------------------------------------------------- sysctl

SYSCTL_RULES: dict[str, tuple] = {}


def _sys(keys: list[str] | tuple[str, ...], rule: str, allowed: set[str], severity: str) -> None:
    for key in keys:
        SYSCTL_RULES[key] = (rule, allowed, severity)


_sys(["kernel.randomize_va_space"], "KERN-INFO", {"2"}, "high")
_sys(["kernel.kptr_restrict"], "KERN-INFO", {"1", "2"}, "medium")
_sys(["kernel.dmesg_restrict"], "KERN-INFO", {"1"}, "low")
_sys(["kernel.yama.ptrace_scope"], "KERN-PTRACE", {"1", "2", "3"}, "medium")
_sys(["fs.suid_dumpable"], "KERN-PTRACE", {"0"}, "medium")
_sys(["net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"], "KERN-FORWARD", {"0"}, "medium")
_sys(["net.ipv4.tcp_syncookies"], "KERN-NETWORK", {"1"}, "medium")
for _iface in ("all", "default"):
    _sys([f"net.ipv4.conf.{_iface}.{name}" for name in
          ("accept_redirects", "secure_redirects", "send_redirects", "accept_source_route")],
         "KERN-ROUTING", {"0"}, "medium")
    _sys([f"net.ipv6.conf.{_iface}.{name}" for name in ("accept_redirects", "accept_source_route")],
         "KERN-ROUTING", {"0"}, "medium")
    _sys([f"net.ipv4.conf.{_iface}.rp_filter"], "KERN-NETWORK", {"1", "2"}, "medium")


def normalize_sysctl(key: str) -> str:
    key = key.strip()
    if key.startswith("-"):
        key = key[1:].strip()
    # systemd also accepts slash-separated keys. Slashes take precedence as
    # separators when present, which allows interface names containing dots.
    if "/" in key:
        return key.lstrip("/").replace("/", ".")
    return key


def parse_sysctl(report: Report, paths: list[Path]) -> dict[str, Setting]:
    values: dict[str, Setting] = {}
    for path in paths:
        for line_no, raw in logical_lines(report.load(path)):
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if "=" not in line:
                report.add("PARSE", "medium", "sysctl line has no '='", path, line_no)
                continue
            key, value = line.split("=", 1)
            key = normalize_sysctl(key)
            value = re.split(r"\s+[#;]", value, maxsplit=1)[0].strip()
            if not key or not value:
                report.add("PARSE", "medium", "sysctl key or value is empty", path, line_no)
                continue
            values[key] = Setting(value, str(path), line_no)
    return values


def check_sysctl(report: Report, paths: list[Path]) -> None:
    if not paths:
        return
    values = parse_sysctl(report, paths)
    for key, (rule, allowed, severity) in SYSCTL_RULES.items():
        setting = values.get(key)
        if setting is None:
            report.add(rule, "low", f"{key} is not set; expected {' or '.join(sorted(allowed))}", paths[0])
        elif setting.value not in allowed:
            report.at(rule, severity,
                      f"{key} is {setting.value}; expected {' or '.join(sorted(allowed))}", setting)
        elif key.endswith(".rp_filter") and setting.value == "2":
            report.at(rule, "info", f"{key} uses loose reverse path filtering; confirm the routing exception", setting)

    # Check explicit per-interface settings that contradict the baseline.
    for key, setting in values.items():
        if key in SYSCTL_RULES:
            continue
        match = re.fullmatch(r"net\.(ipv4|ipv6)\.conf\.(.+)\.([a-z_]+)", key)
        if not match:
            continue
        family, interface, name = match.groups()
        general = SYSCTL_RULES.get(f"net.{family}.conf.all.{name}")
        if family == "ipv6" and name == "forwarding":
            general = None
        if general and name != "forwarding":
            rule, allowed, severity = general
            if setting.value not in allowed:
                report.at(rule, severity,
                          f"{key} is {setting.value} on interface {interface}; expected {' or '.join(sorted(allowed))}",
                          setting)


# ---------------------------------------------------------------- fstab

def check_fstab(report: Report, path: Path) -> None:
    mounts: dict[str, tuple[str, list[str], int]] = {}
    for line_no, raw in enumerate(report.load(path).splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) < 4 or len(fields) > 6:
            report.add("PARSE", "medium", "fstab entry must have four to six fields", path, line_no)
            continue
        mount = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), fields[1])
        if len(mount) > 1:
            mount = mount.rstrip("/") or "/"
        fstype = fields[2]
        options = fields[3].split(",")
        if len(fields) >= 5 and any(not re.fullmatch(r"\d+", x) for x in fields[4:]):
            report.add("PARSE", "medium", "fstab dump and pass fields must be numbers", path, line_no)
        if mount in mounts and fstype != "swap":
            report.add("PARSE", "low", f"duplicate fstab entry for {mount}; checking the last one", path, line_no)
        mounts[mount] = (fstype, options, line_no)

    for required in ("/tmp", "/dev/shm"):
        if required not in mounts:
            report.add("FS-TMP", "low",
                       f"{required} has no fstab entry; check systemd mount units such as tmp.mount", path)

    data_prefixes = ("/home", "/srv", "/mnt", "/media")
    for mount, (fstype, options, line_no) in mounts.items():
        if fstype in ("swap", "none") and mount in ("swap", "none"):
            continue
        if fstype == "swap":
            continue
        temporary = mount in ("/tmp", "/var/tmp", "/dev/shm")
        data = any(mount == p or mount.startswith(p + "/") for p in data_prefixes)
        if not temporary and not data:
            continue
        effective = {"dev": True, "suid": True, "exec": True}
        pairs = {"nodev": ("dev", False), "dev": ("dev", True),
                 "nosuid": ("suid", False), "suid": ("suid", True),
                 "noexec": ("exec", False), "exec": ("exec", True)}
        for option in options:
            if option in ("user", "users"):
                effective.update(dev=False, suid=False, exec=False)
            elif option == "defaults":
                effective.update(dev=True, suid=True, exec=True)
            elif option in pairs:
                name, enabled = pairs[option]
                effective[name] = enabled
        wanted = ["nodev", "nosuid"] + (["noexec"] if temporary else [])
        missing = [o for o in wanted if effective[o[2:]]]
        if missing:
            report.add("FS-MOUNT", "medium" if temporary else "low",
                       f"{mount} is missing mount options: {', '.join(missing)}", path, line_no)
        if "noauto" in options and temporary:
            report.add("FS-MOUNT", "medium", f"{mount} has noauto and will not mount at boot", path, line_no)


# ---------------------------------------------------------------- sudoers

def sudo_strip_comment(line: str) -> str:
    quoted = False
    escaped = False
    for i, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == '"':
            quoted = not quoted
        elif ch == "#" and not quoted:
            rest = line[i:]
            if re.match(r"#include(?:dir)?\s", rest) and not line[:i].strip():
                continue
            # Numeric user and group IDs, for example #1000 or %#1000.
            if i + 1 < len(line) and line[i + 1].isdigit():
                continue
            return line[:i]
    return line


def split_sudo_options(text: str) -> list[str]:
    result = []
    buf = ""
    quoted = False
    for ch in text:
        if ch == '"':
            quoted = not quoted
        if ch == "," and not quoted:
            result.append(buf.strip())
            buf = ""
        else:
            buf += ch
    if buf.strip():
        result.append(buf.strip())
    return result


def check_sudoers(report: Report, path: Path, root: Path | None = None) -> None:
    if root is not None:
        scope = Scope(root)
    else:
        absolute = path.resolve()
        if absolute.parent.name == "etc":
            scope = Scope(absolute.parent.parent)
        else:
            scope = Scope(absolute.parent)
        path = absolute
    standalone_flat = root is None and scope.base.name != "" and path.parent == scope.base and not (scope.base / "etc").is_dir()

    aliases: dict[str, str] = {}
    entries: list[Setting] = []

    def map_include(name: str, source: Path, line: int) -> Path | None:
        if name.startswith("%:"):
            report.add("PARSE", "medium", "sudoers include with an escaped path was not followed", source, line)
            return None
        if name.startswith("/"):
            if standalone_flat:
                # Allow a standalone sudoers file to include a sibling directory
                # when the include names /etc/<something>.
                if name.startswith("/etc/"):
                    return scope.resolve(scope.base / name[len("/etc/"):])
                report.add("PARSE", "medium", f"sudoers include {name} was not followed; use --root", source, line)
                return None
            return scope.system(name)
        return scope.resolve(scope.resolve(source).parent / name)

    def walk(file: Path, stack: tuple[Path, ...]) -> None:
        canonical = file.resolve()
        if canonical in stack or len(stack) >= MAX_DEPTH:
            report.add("PARSE", "high", "sudoers include cycle or excessive nesting", file)
            return
        stack += (canonical,)
        for line_no, raw in logical_lines(report.load(file)):
            line = sudo_strip_comment(raw).strip()
            if not line:
                continue
            inc = re.match(r"^(?:@include|#include|@includedir|#includedir)\s+(.+)$", line)
            if inc:
                directive = line.split(None, 1)[0]
                target = map_include(inc.group(1).strip().strip('"'), file, line_no)
                if target is None:
                    continue
                if directive.endswith("dir"):
                    if not target.is_dir():
                        report.add("PARSE", "medium", f"included sudoers directory does not exist: {target}", file, line_no)
                        continue
                    try:
                        children = sorted(target.iterdir(), key=lambda p: p.name)
                    except OSError as exc:
                        raise InputError(f"{target}: cannot list: {exc.strerror}") from exc
                    for child in children:
                        # sudo ignores files containing a dot or ending in a tilde.
                        if "." in child.name or child.name.endswith("~"):
                            continue
                        resolved = scope.resolve(child)
                        if resolved.is_file():
                            walk(resolved, stack)
                elif target.is_file():
                    walk(target, stack)
                else:
                    report.add("PARSE", "medium", f"included sudoers file does not exist: {target}", file, line_no)
                continue
            setting = Setting(line, str(file), line_no)
            entries.append(setting)
            if line.startswith("Cmnd_Alias"):
                body = re.sub(r"^Cmnd_Alias\s+", "", line)
                # Several alias definitions may be separated by a colon.
                for definition in re.split(r"\s+:\s+", body):
                    if "=" in definition:
                        name, value = definition.split("=", 1)
                        aliases[name.strip()] = value.strip()

    walk(path, ())

    def commands_are_all(commands: str, seen: frozenset[str] = frozenset()) -> bool:
        for command in re.split(r",", commands):
            command = command.strip()
            command = re.sub(r"^(?:[A-Z_]+:\s*)+", "", command).strip()
            if command == "ALL":
                return True
            if command in aliases and command not in seen:
                if commands_are_all(aliases[command], seen | {command}):
                    return True
        return False

    for entry in entries:
        line = entry.value
        if re.match(r"^Defaults(?:[:@>!]|\s|$)", line):
            match = re.match(r"^Defaults(?:[:@>!]\S+)?\s+(.*)$", line)
            if not match:
                report.at("PARSE", "medium", "invalid sudoers Defaults line", entry)
                continue
            defaults = match.group(1)
            # Defaults are usually comma-separated; accept whitespace-separated
            # flags as well.
            options: list[str] = []
            for option in split_sudo_options(defaults):
                if re.search(r"=", option):
                    options.append(option)
                else:
                    options.extend(option.split())
            for option in options:
                compact = re.sub(r"\s+", "", option)
                if compact in ("!env_reset", "env_reset=false"):
                    report.at("SUDO-AUTH", "high", "sudo does not reset the environment", entry)
                elif compact in ("!authenticate",):
                    report.at("SUDO-AUTH", "high", "sudo disables authentication with !authenticate", entry)
                elif compact in ("!use_pty",):
                    report.at("SUDO-AUTH", "low", "sudo disables use_pty", entry)
                elif compact.startswith("timestamp_timeout="):
                    raw = compact.split("=", 1)[1].strip('"')
                    try:
                        timeout = float(raw)
                    except ValueError:
                        report.at("PARSE", "medium", f"invalid timestamp_timeout: {raw}", entry)
                        continue
                    if timeout < 0:
                        report.at("SUDO-AUTH", "high", "sudo authentication never expires", entry)
                    elif timeout > 15:
                        report.at("SUDO-AUTH", "medium", f"sudo authentication lasts {raw} minutes; expected 15 or less", entry)
                elif re.match(r"^env_keep\+?=", compact):
                    dangerous = [v for v in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH",
                                             "BASH_ENV", "ENV", "PERL5OPT")
                                 if re.search(rf"\b{v}\b", option)]
                    if dangerous:
                        report.at("SUDO-AUTH", "high",
                                  "sudo preserves environment variables that can change execution: " + ", ".join(dangerous),
                                  entry)
            continue

        if re.match(r"^(User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias)\b", line):
            continue

        # Find the host specification. The principal can be a comma-separated list.
        host = re.search(r"(?:^|[\s,])(ALL|localhost|[A-Z][A-Z0-9_]*)\s*=\s*", line)
        if not host:
            host = re.search(r"\s+=\s*=?\s*", line)
        # General form: principal, principal HOST[,HOST] = ...
        eq = line.find("=")
        if eq < 0:
            if host is None:
                report.at("PARSE", "medium", "sudoers line could not be interpreted", entry)
                continue

        parsed = re.match(r"^(.*?)\s+((?:!)?[\w./*:-]+(?:\s*,\s*(?:!)?[\w./*:-]+)*)\s*=\s*(.+)$", line)
        if not parsed:
            report.at("PARSE", "medium", "sudoers line could not be interpreted", entry)
            continue

        principal = parsed.group(1).strip()
        hosts = parsed.group(2).strip()
        spec = parsed.group(3).strip()

        # The host group above is lazy only in the principal. If the principal
        # is a list, the regex still consumes the whole text before '='.
        del hosts

        body = spec
        runas = ""
        if body.startswith("("):
            end = body.find(")")
            if end == -1:
                report.at("PARSE", "medium", "unterminated sudoers RunAs list", entry)
                continue
            runas = body[1:end].strip()
            body = body[end + 1:].strip()

        tags = re.findall(r"\b(NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|NOSETENV|LOG_INPUT|LOG_OUTPUT)\s*:", line)
        all_commands = commands_are_all(body)
        root_as_root = principal in ("root", "#0") and runas in ("", "ALL", "ALL:ALL", "root")

        if "NOPASSWD" in tags:
            if all_commands:
                report.at("SUDO-AUTH", "critical", f"{principal} can run any command without sudo authentication", entry)
            else:
                report.at("SUDO-AUTH", "medium", f"{principal} can run selected commands without sudo authentication", entry)

        if all_commands and not root_as_root:
            if principal == "ALL":
                report.at("SUDO-GRANT", "critical", "every user has unrestricted sudo access", entry)
            else:
                report.at("SUDO-GRANT", "info",
                          f"{principal} has full sudo access; confirm that this principal is an administrator", entry)

        if "SETENV" in tags and not root_as_root:
            report.at("SUDO-AUTH", "medium", f"{principal} can change the environment through sudo SETENV", entry)

        if not root_as_root and not all_commands:
            # Wildcards in command arguments allow callers to pass extra arguments.
            command_text = re.sub(r"\b(?:NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|NOSETENV)\s*:", "", body)
            if "*" in command_text:
                report.at("SUDO-GRANT", "medium", f"{principal} has a sudo command containing a wildcard", entry)


# ---------------------------------------------------------------- accounts and logs

def check_passwd(report: Report, path: Path) -> None:
    for line_no, raw in enumerate(report.load(path).splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) != 7:
            report.add("PARSE", "medium", "passwd entry must have seven fields", path, line_no)
            continue
        user, password, uid = fields[0], fields[1], fields[2]
        if uid.isdigit() and int(uid) == 0 and user != "root":
            report.add("ACCT-UID", "critical", f"account {user} has UID 0", path, line_no)
        if password == "":
            report.add("ACCT-EMPTY", "critical", f"account {user} has an empty password field in passwd", path, line_no)


def check_shadow(report: Report, path: Path) -> None:
    for line_no, raw in enumerate(report.load(path).splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) < 2 or len(fields) > 9:
            report.add("PARSE", "medium", "shadow entry has an invalid number of fields", path, line_no)
            continue
        if fields[1] == "":
            report.add("ACCT-EMPTY", "critical", f"account {fields[0]} has an empty password hash", path, line_no)


def check_journald(report: Report, paths: list[Path]) -> None:
    if not paths:
        return
    values: dict[str, Setting] = {}
    for path in paths:
        parser = configparser.ConfigParser(interpolation=None, strict=False, default_section="__none__")
        parser.optionxform = str.lower
        text = report.load(path)
        # Track line numbers separately because ConfigParser discards them.
        try:
            parser.read_string(text)
        except configparser.Error:
            report.add("PARSE", "medium", "journald configuration could not be parsed", path)
            continue
        section = ""
        for line_no, raw in logical_lines(text):
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
                continue
            if section == "Journal" and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip().lower()] = Setting(value.strip(), str(path), line_no)

    storage = values.get("storage")
    if storage is None:
        report.add("LOG-JOURNAL", "medium", "journald Storage is not set explicitly; expected persistent", paths[0])
    elif storage.value.lower() != "persistent":
        report.at("LOG-JOURNAL", "medium", f"journald Storage is {storage.value}; expected persistent", storage)

    if "systemmaxuse" not in values and "maxretentionsec" not in values:
        report.add("LOG-RETENTION", "low", "journald sets neither SystemMaxUse nor MaxRetentionSec", paths[0])


def audit_path_matches(actual: str, expected: str) -> bool:
    actual = actual.rstrip("/") or "/"
    expected = expected.rstrip("/") or "/"
    return expected == actual or (actual != "/" and expected.startswith(actual + "/"))


def check_audit(report: Report, paths: list[Path]) -> None:
    if not paths:
        return
    watches: list[tuple[str, str]] = []
    for path in paths:
        for line_no, raw in enumerate(report.load(path).splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            tokens = line.split()
            if tokens == ["-D"]:
                watches.clear()
                continue
            if "-w" in tokens:
                try:
                    watch = tokens[tokens.index("-w") + 1]
                    perms = tokens[tokens.index("-p") + 1] if "-p" in tokens else "wa"
                except IndexError:
                    report.add("PARSE", "medium", "audit watch is missing an argument", path, line_no)
                    continue
                watches.append((watch, perms))
            elif "-F" in tokens:
                fields = [tokens[i + 1] for i, t in enumerate(tokens[:-1]) if t == "-F"]
                target = None
                perms = ""
                for field in fields:
                    if field.startswith(("path=", "dir=")):
                        target = field.split("=", 1)[1]
                    elif field.startswith("perm="):
                        perms = field.split("=", 1)[1]
                if target:
                    watches.append((target, perms))

    required = ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/sudoers",
                "/etc/sudoers.d", "/etc/ssh/sshd_config")
    for expected in required:
        covered = any(audit_path_matches(path, expected) and "w" in perms and "a" in perms
                      for path, perms in watches)
        if not covered:
            report.add("AUDIT-RULES", "medium", f"no audit rule records write and attribute changes to {expected}", paths[0])


# ---------------------------------------------------------------- root discovery

def layered_files(scope: Scope, directories: tuple[str, ...], suffix: str = ".conf") -> list[Path]:
    """Collect drop-ins by basename. Earlier directories override later ones."""
    chosen: dict[str, Path | None] = {}
    for directory in directories:
        base = scope.system(directory)
        if not base.is_dir():
            continue
        try:
            children = sorted(base.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            raise InputError(f"{base}: cannot list: {exc.strerror}") from exc
        for child in children:
            if not child.name.endswith(suffix) or child.name in chosen:
                continue
            if child.is_symlink() and os.readlink(child) == "/dev/null":
                chosen[child.name] = None
                continue
            resolved = scope.resolve(child)
            if resolved.is_file():
                chosen[child.name] = resolved
    return [chosen[name] for name in sorted(chosen) if chosen[name] is not None]  # type: ignore[misc]


def check_permissions(report: Report, scope: Scope) -> None:
    limits = {
        "/etc/passwd": 0o644,
        "/etc/group": 0o644,
        "/etc/shadow": 0o640,
        "/etc/gshadow": 0o640,
        "/etc/sudoers": 0o440,
    }
    sudo_dir = scope.system("/etc/sudoers.d")
    if sudo_dir.is_dir():
        for child in sorted(sudo_dir.iterdir()):
            if child.is_file() and "." not in child.name and not child.name.endswith("~"):
                limits["/etc/sudoers.d/" + child.name] = 0o440
    for name, limit in limits.items():
        path = scope.system(name)
        if not path.exists():
            continue
        info = path.stat()
        mode = stat.S_IMODE(info.st_mode)
        extra = mode & ~limit
        if extra:
            report.add("FS-PERM", "high", f"{name} has mode {mode:04o}; allowed bits are limited to {limit:04o}", path)
        if info.st_uid != 0:
            report.add("FS-PERM", "high", f"{name} is owned by UID {info.st_uid}; expected UID 0", path)


def check_root(report: Report, root: Path, permissions: bool = False) -> None:
    if not root.is_dir():
        raise InputError(f"{root}: root directory does not exist or is not a directory")
    scope = Scope(root)

    sshd = scope.system("/etc/ssh/sshd_config")
    if sshd.is_file():
        check_sshd(report, sshd, scope.base)

    sysctls = layered_files(scope, ("/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d",
                                   "/usr/lib/sysctl.d", "/lib/sysctl.d"))
    legacy = scope.system("/etc/sysctl.conf")
    if legacy.is_file() and legacy not in sysctls:
        sysctls.append(legacy)
    check_sysctl(report, sysctls)

    fstab = scope.system("/etc/fstab")
    if fstab.is_file():
        check_fstab(report, fstab)
    sudoers = scope.system("/etc/sudoers")
    if sudoers.is_file():
        check_sudoers(report, sudoers, scope.base)
    passwd = scope.system("/etc/passwd")
    if passwd.is_file():
        check_passwd(report, passwd)

    journal: list[Path] = []
    main_journal = scope.system("/etc/systemd/journald.conf")
    if main_journal.is_file():
        journal.append(main_journal)
    journal += layered_files(scope, ("/etc/systemd/journald.conf.d", "/run/systemd/journald.conf.d",
                                    "/usr/local/lib/systemd/journald.conf.d",
                                    "/usr/lib/systemd/journald.conf.d"))
    check_journald(report, journal)
    check_audit(report, layered_files(scope, ("/etc/audit/rules.d",), ".rules"))

    if not report.files:
        raise InputError(f"{root}: no supported configuration files found")

    missing = [name for name, present in (
        ("/etc/ssh/sshd_config", sshd.is_file()),
        ("sysctl configuration", bool(sysctls)),
        ("/etc/fstab", fstab.is_file()),
        ("/etc/sudoers", sudoers.is_file()),
    ) if not present]
    for name in missing:
        report.add("PARSE", "info", f"{name} not found under root; this area was not checked", scope.base)

    if permissions:
        check_permissions(report, scope)


# ---------------------------------------------------------------- output

def clean(text: str) -> str:
    """Keep control characters from input files out of terminal output."""
    return "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" if ord(ch) < 256 else "?" for ch in text)


def summary(findings: list[Finding]) -> dict[str, int]:
    return {severity: sum(1 for f in findings if f.severity == severity) for severity in SEVERITIES}


def render(report: Report, fmt: str) -> str:
    findings = report.sorted()
    if fmt == "json":
        return json.dumps({
            "tool": "lnxcheck",
            "version": VERSION,
            "files": report.files,
            "summary": summary(findings),
            "findings": [asdict(f) for f in findings],
        }, indent=2) + "\n"
    if fmt == "sarif":
        used = sorted({f.rule for f in findings})
        rules = [{"id": rule, "shortDescription": {"text": RULES[rule][1]},
                  "properties": {"control": RULES[rule][0]}} for rule in used]
        levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
        results = []
        for f in findings:
            physical: dict = {"artifactLocation": {"uri": Path(f.file).absolute().as_uri()}}
            if f.line > 0:
                physical["region"] = {"startLine": f.line}
            results.append({
                "ruleId": f.rule,
                "ruleIndex": used.index(f.rule),
                "level": levels[f.severity],
                "message": {"text": f.message},
                "locations": [{"physicalLocation": physical}],
                "properties": {"severity": f.severity, "control": f.control},
            })
        return json.dumps({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "lnxcheck", "version": VERSION, "rules": rules}},
                "results": results,
            }],
        }, indent=2) + "\n"

    lines = []
    for f in findings:
        location = f.file + (f":{f.line}" if f.line else "")
        lines.append(clean(f"{f.severity.upper():8} {f.rule:15} {f.control}  {f.message} [{location}]"))
    counts = summary(findings)
    lines.append(f"Checked {len(report.files)} file(s): " +
                 ", ".join(f"{counts[s]} {s}" for s in SEVERITIES))
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Check local Linux configuration files offline. The checker never changes files or uses the network.")
    parser.add_argument("--root", type=Path, help="directory containing a copy of etc/, or / to check this machine")
    parser.add_argument("--sshd", type=Path, action="append", default=[], help="sshd_config file; may be repeated")
    parser.add_argument("--sysctl", type=Path, action="append", default=[],
                        help="sysctl file; repeat in application order, later files win")
    parser.add_argument("--fstab", type=Path, action="append", default=[], help="fstab file; may be repeated")
    parser.add_argument("--sudoers", type=Path, action="append", default=[], help="sudoers file; may be repeated")
    parser.add_argument("--journald", type=Path, action="append", default=[], help="journald file; may be repeated")
    parser.add_argument("--audit", type=Path, action="append", default=[], help="audit rules file; may be repeated")
    parser.add_argument("--passwd", type=Path, action="append", default=[], help="passwd file; may be repeated")
    parser.add_argument("--shadow", type=Path, action="append", default=[],
                        help="shadow file; reports only account names, never hashes")
    parser.add_argument("--check-permissions", action="store_true",
                        help="also check ownership and mode of sensitive files under --root")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info", "none"),
                        default="medium", help="lowest severity that returns exit code 1 (default: medium)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    selected = [args.sshd, args.sysctl, args.fstab, args.sudoers, args.journald, args.audit, args.passwd, args.shadow]
    if args.root is None and not any(selected):
        parser.error("give --root or at least one configuration file")
    if args.check_permissions and args.root is None:
        parser.error("--check-permissions requires --root")

    report = Report()
    try:
        if args.root is not None:
            check_root(report, args.root, args.check_permissions)
        for path in args.sshd:
            check_sshd(report, path)
        check_sysctl(report, args.sysctl)
        for path in args.fstab:
            check_fstab(report, path)
        for path in args.sudoers:
            check_sudoers(report, path)
        check_journald(report, args.journald)
        check_audit(report, args.audit)
        for path in args.passwd:
            check_passwd(report, path)
        for path in args.shadow:
            check_shadow(report, path)
    except (InputError, OSError) as exc:
        print(clean(f"lnxcheck: {exc}"), file=sys.stderr)
        return 2

    sys.stdout.write(render(report, args.format))
    if args.fail_on == "none":
        return 0
    threshold = RANK[args.fail_on]
    return 1 if any(RANK[f.severity] <= threshold for f in report.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
