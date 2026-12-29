import ast
import json
import shutil
from pathlib import Path

import pytest

import lnxcheck

ROOT = Path(__file__).resolve().parent.parent
GOOD = ROOT / "examples" / "rootfs"
WEAK = ROOT / "tests" / "fixtures" / "weak"
GOOD_SSH = (GOOD / "etc/ssh/sshd_config.d/00-hardening.conf").read_text()


def write(tmp_path, name, text):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def ssh(tmp_path, *overrides, prepend="", append=""):
    keys = {line.split()[0].lower() for line in overrides}
    kept = []
    for line in GOOD_SSH.splitlines():
        if line and not line.startswith("#") and line.split()[0].lower() in keys:
            continue
        kept.append(line)
    text = prepend + "\n".join(list(overrides) + kept) + "\n" + append
    report = lnxcheck.Report()
    lnxcheck.check_sshd(report, write(tmp_path, "sshd_config", text))
    return report.findings


def rules(findings):
    return {f.rule for f in findings}


def run_cli(capsys, *args):
    code = lnxcheck.main([str(a) for a in args])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_hardened_root_has_only_expected_information():
    report = lnxcheck.Report()
    lnxcheck.check_root(report, GOOD)
    assert len(report.files) == 9
    assert [(f.rule, f.severity) for f in report.findings] == [("SUDO-GRANT", "info")]


def test_weak_root_covers_all_major_areas():
    report = lnxcheck.Report()
    lnxcheck.check_root(report, WEAK)
    expected = {
        "SSH-ROOT", "SSH-AUTH", "SSH-ACCESS", "SSH-FORWARD", "SSH-LIMITS", "SSH-LEGACY",
        "SSH-ALGORITHMS", "SSH-LOG", "SUDO-GRANT", "SUDO-AUTH", "FS-MOUNT", "KERN-INFO",
        "KERN-PTRACE", "KERN-ROUTING", "KERN-NETWORK", "KERN-FORWARD", "ACCT-UID",
        "LOG-JOURNAL", "AUDIT-RULES",
    }
    assert expected <= rules(report.findings)


@pytest.mark.parametrize("line", [
    "PermitRootLogin yes",
    "permitrootlogin=yes",
    "PERMITROOTLOGIN = yes",
    'PermitRootLogin "yes"',
    "PermitRootLogin yes # temporary",
])
def test_ssh_syntax_variants(tmp_path, line):
    findings = ssh(tmp_path, line)
    assert any(f.rule == "SSH-ROOT" and f.severity == "high" for f in findings)


def test_ssh_first_value_wins(tmp_path):
    findings = ssh(tmp_path, append="PermitRootLogin yes\nPasswordAuthentication yes\n")
    assert findings == []


def test_ssh_comments_are_ignored(tmp_path):
    assert ssh(tmp_path, prepend="# PermitRootLogin yes\n\n   # PasswordAuthentication yes\n") == []


@pytest.mark.parametrize("value", ["prohibit-password", "without-password", "forced-commands-only"])
def test_restricted_root_login_is_medium(tmp_path, value):
    findings = ssh(tmp_path, f"PermitRootLogin {value}")
    assert [(f.rule, f.severity) for f in findings] == [("SSH-ROOT", "medium")]


def test_ssh_defaults_apply_to_empty_file(tmp_path):
    report = lnxcheck.Report()
    lnxcheck.check_sshd(report, write(tmp_path, "empty", ""))
    assert {"SSH-ROOT", "SSH-AUTH", "SSH-ACCESS"} <= rules(report.findings)
    assert any("default" in f.message for f in report.findings)


def test_ssh_challenge_response_alias(tmp_path):
    findings = ssh(tmp_path, prepend="ChallengeResponseAuthentication yes\n")
    assert any("kbdinteractiveauthentication" in f.message for f in findings)


def test_ssh_match_override_is_reported_with_context(tmp_path):
    findings = ssh(tmp_path, append="Match Group legacy\n  PasswordAuthentication yes\n")
    assert len(findings) == 1
    assert findings[0].rule == "SSH-AUTH"
    assert findings[0].message.startswith("Match Group legacy:")


def test_ssh_match_first_setting_wins(tmp_path):
    findings = ssh(tmp_path, append="Match User alice\n PasswordAuthentication no\n PasswordAuthentication yes\n")
    assert findings == []


def test_ssh_include_inside_match_stays_conditional(tmp_path):
    write(tmp_path, "extra.conf", "PasswordAuthentication yes\n")
    path = write(tmp_path, "main.conf", GOOD_SSH + "\nMatch User bob\nInclude extra.conf\n")
    report = lnxcheck.Report()
    lnxcheck.check_sshd(report, path)
    assert len(report.findings) == 1
    assert report.findings[0].file.endswith("extra.conf")
    assert "Match User bob" in report.findings[0].message


def test_ssh_includes_use_lexical_order(tmp_path):
    write(tmp_path, "etc/ssh/sshd_config", "Include sshd_config.d/*.conf\n" + GOOD_SSH)
    write(tmp_path, "etc/ssh/sshd_config.d/20-late.conf", "PermitRootLogin no\n")
    write(tmp_path, "etc/ssh/sshd_config.d/10-early.conf", "PermitRootLogin yes\n")
    report = lnxcheck.Report()
    lnxcheck.check_sshd(report, tmp_path / "etc/ssh/sshd_config", tmp_path)
    assert [f.rule for f in report.findings] == ["SSH-ROOT"]
    assert report.findings[0].file.endswith("10-early.conf")


def test_inferred_root_for_standard_ssh_path():
    report = lnxcheck.Report()
    lnxcheck.check_sshd(report, GOOD / "etc/ssh/sshd_config")
    assert report.findings == []
    assert len(report.files) == 2


def test_ssh_include_cycle(tmp_path):
    path = write(tmp_path, "loop.conf", GOOD_SSH + "\nInclude loop.conf\n")
    report = lnxcheck.Report()
    lnxcheck.check_sshd(report, path)
    assert any("cycle" in f.message for f in report.findings)


def test_standalone_absolute_include_is_not_read(tmp_path):
    path = write(tmp_path, "main.conf", "Include /etc/ssh/sshd_config.d/*.conf\n" + GOOD_SSH)
    report = lnxcheck.Report()
    lnxcheck.check_sshd(report, path)
    assert len(report.findings) == 1
    assert "use --root" in report.findings[0].message


def test_ssh_include_cannot_leave_root(tmp_path):
    write(tmp_path, "outside.conf", "PermitRootLogin yes\n")
    path = write(tmp_path, "root/etc/ssh/sshd_config", "Include /../outside.conf\n")
    with pytest.raises(lnxcheck.InputError):
        lnxcheck.check_sshd(lnxcheck.Report(), path, tmp_path / "root")


def test_disable_forwarding_overrides_other_forwarding_settings(tmp_path):
    assert ssh(tmp_path, "DisableForwarding yes", "X11Forwarding yes", "AllowTcpForwarding yes") == []
    findings = ssh(tmp_path, "DisableForwarding no", "AllowTcpForwarding local")
    assert [f.rule for f in findings] == ["SSH-FORWARD"]


def test_disable_forwarding_does_not_allow_user_environment(tmp_path):
    findings = ssh(tmp_path, "PermitUserEnvironment yes")
    assert [f.rule for f in findings] == ["SSH-FORWARD"]


@pytest.mark.parametrize("directive", ["AllowUsers *", "AllowGroups *", "AllowUsers *@192.0.2.1"])
def test_broad_ssh_access_patterns(tmp_path, directive):
    findings = ssh(tmp_path, "AllowGroups linux-admins", directive) if not directive.startswith("AllowGroups") else ssh(tmp_path, directive)
    assert "SSH-ACCESS" in rules(findings)


def test_allowusers_satisfies_access_restriction(tmp_path):
    lines = [l for l in GOOD_SSH.splitlines() if not l.startswith("AllowGroups")]
    path = write(tmp_path, "ssh.conf", "\n".join(lines) + "\nAllowUsers alice bob@192.0.2.0/24\n")
    report = lnxcheck.Report()
    lnxcheck.check_sshd(report, path)
    assert report.findings == []


@pytest.mark.parametrize("line,rule", [
    ("MaxAuthTries many", "PARSE"),
    ("MaxAuthTries 0", "SSH-LIMITS"),
    ("LoginGraceTime soon", "PARSE"),
    ("LoginGraceTime 2m", "SSH-LIMITS"),
    ("ClientAliveInterval 0", "SSH-LIMITS"),
    ("ClientAliveInterval bad", "PARSE"),
    ("LogLevel DEBUG2", "SSH-LOG"),
    ("LogLevel INFO", "SSH-LOG"),
    ("Ciphers chacha20-poly1305@openssh.com,3des-cbc", "SSH-ALGORITHMS"),
])
def test_ssh_individual_findings(tmp_path, line, rule):
    assert rule in rules(ssh(tmp_path, line))


def test_algorithm_removal_list_is_not_flagged(tmp_path):
    assert ssh(tmp_path, "Ciphers -aes128-cbc,*-cbc") == []


@pytest.mark.parametrize("value,seconds", [
    ("30", 30), ("1m", 60), ("1m30s", 90), ("2h", 7200), ("", None), ("10x", None), ("1m20", None),
])
def test_parse_ssh_time(value, seconds):
    assert lnxcheck.parse_ssh_time(value) == seconds


def test_malformed_ssh_line(tmp_path):
    assert "PARSE" in rules(ssh(tmp_path, append="NotASetting\n"))


def test_sysctl_later_file_wins(tmp_path):
    first = GOOD / "etc/sysctl.d/90-hardening.conf"
    second = write(tmp_path, "99.conf", "kernel.randomize_va_space=0\n")
    report = lnxcheck.Report()
    lnxcheck.check_sysctl(report, [first, second])
    assert [(f.rule, f.line) for f in report.findings] == [("KERN-INFO", 1)]


def test_sysctl_normalization_and_comments(tmp_path):
    path = write(tmp_path, "s.conf", "; comment\n# comment\n-net/ipv4/ip_forward = 0\nkernel.kptr_restrict=2 # hide\n")
    values = lnxcheck.parse_sysctl(lnxcheck.Report(), [path])
    assert values["net.ipv4.ip_forward"].value == "0"
    assert values["kernel.kptr_restrict"].value == "2"


@pytest.mark.parametrize("line", ["kernel.randomize_va_space", "= 1", "kernel.x ="])
def test_sysctl_malformed_lines(tmp_path, line):
    report = lnxcheck.Report()
    lnxcheck.parse_sysctl(report, [write(tmp_path, "s.conf", line + "\n")])
    assert [f.rule for f in report.findings] == ["PARSE"]


def test_sysctl_loose_reverse_path_is_informational(tmp_path):
    report = lnxcheck.Report()
    other = write(tmp_path, "99.conf", "net.ipv4.conf.all.rp_filter=2\n")
    lnxcheck.check_sysctl(report, [GOOD / "etc/sysctl.d/90-hardening.conf", other])
    assert [f.severity for f in report.findings] == ["info"]


def test_sysctl_root_precedence(tmp_path):
    write(tmp_path, "usr/lib/sysctl.d/50-test.conf", "kernel.kptr_restrict=0\n")
    write(tmp_path, "etc/sysctl.d/50-test.conf", "kernel.kptr_restrict=1\n")
    write(tmp_path, "usr/lib/sysctl.d/60-vendor.conf", "kernel.kptr_restrict=2\n")
    write(tmp_path, "etc/sysctl.d/70-mask.conf", "")
    (tmp_path / "etc/sysctl.d/70-mask.conf").unlink()
    (tmp_path / "etc/sysctl.d/70-mask.conf").symlink_to("/dev/null")
    write(tmp_path, "usr/lib/sysctl.d/70-mask.conf", "kernel.kptr_restrict=0\n")
    scope = lnxcheck.Scope(tmp_path)
    files = lnxcheck.layered_files(scope, ("/etc/sysctl.d", "/usr/lib/sysctl.d"))
    values = lnxcheck.parse_sysctl(lnxcheck.Report(), files)
    assert len(files) == 2
    assert values["kernel.kptr_restrict"].value == "2"


def test_relative_symlink_inside_root_is_read_once(tmp_path):
    shutil.copytree(GOOD, tmp_path / "root")
    root = tmp_path / "root"
    (root / "etc/sysctl.conf").write_text("kernel.dmesg_restrict=1\n")
    (root / "etc/sysctl.d/99-sysctl.conf").symlink_to("../sysctl.conf")
    report = lnxcheck.Report()
    lnxcheck.check_root(report, root)
    assert sum(1 for f in report.files if f.endswith("sysctl.conf")) == 1


def test_absolute_symlink_resolves_within_copied_root(tmp_path):
    write(tmp_path, "etc/real", "content\n")
    (tmp_path / "etc/link").symlink_to("/etc/real")
    assert lnxcheck.Scope(tmp_path).system("/etc/link") == (tmp_path / "etc/real").resolve()


def fstab(tmp_path, text):
    report = lnxcheck.Report()
    lnxcheck.check_fstab(report, write(tmp_path, "fstab", text))
    return report.findings


def test_fstab_option_order(tmp_path):
    text = (
        "tmpfs /tmp tmpfs defaults,nodev,nosuid,noexec 0 0\n"
        "tmpfs /dev/shm tmpfs noexec,nosuid,nodev 0 0\n"
    )
    assert fstab(tmp_path, text) == []
    findings = fstab(tmp_path, text.replace("defaults,nodev,nosuid,noexec", "nodev,nosuid,noexec,defaults"))
    assert len(findings) == 1
    assert "nodev, nosuid, noexec" in findings[0].message


def test_fstab_user_option_implies_restrictions(tmp_path):
    text = "tmpfs /tmp tmpfs user 0 0\ntmpfs /dev/shm tmpfs users 0 0\n"
    assert fstab(tmp_path, text) == []


def test_fstab_missing_temporary_mounts(tmp_path):
    findings = fstab(tmp_path, "# comment\n/dev/sda1 / ext4 defaults 0 1\n")
    assert [f.rule for f in findings] == ["FS-TMP", "FS-TMP"]


@pytest.mark.parametrize("line", [
    "tmpfs /tmp",
    "a /tmp tmpfs defaults 0 0 extra",
    "a /srv ext4 nodev,nosuid x 2",
])
def test_fstab_malformed_entries(tmp_path, line):
    assert "PARSE" in rules(fstab(tmp_path, line))


def test_fstab_escaped_and_duplicate_mounts(tmp_path):
    text = (GOOD / "etc/fstab").read_text()
    text += "/dev/sdb1 /srv/my\\040data ext4 defaults 0 2\n"
    text += "tmpfs /tmp/ tmpfs nodev,nosuid,noexec 0 0\n"
    findings = fstab(tmp_path, text)
    assert any("/srv/my data" in f.message for f in findings)
    assert any("duplicate" in f.message for f in findings)


def sudo(tmp_path, text):
    report = lnxcheck.Report()
    lnxcheck.check_sudoers(report, write(tmp_path, "sudoers", text))
    return report.findings


def test_sudo_root_and_limited_commands_are_quiet(tmp_path):
    text = (
        "Defaults env_reset, timestamp_timeout=0\n"
        "root ALL=(ALL:ALL) ALL\n"
        "#1001 ALL=(root) /usr/bin/id\n"
        "%web ALL=(root) /usr/bin/systemctl reload nginx.service # web team\n"
    )
    assert sudo(tmp_path, text) == []


def test_sudo_command_alias_expansion(tmp_path):
    findings = sudo(tmp_path, "Cmnd_Alias EVERYTHING = ALL\nalice ALL=(ALL) NOPASSWD: EVERYTHING\n")
    assert any(f.rule == "SUDO-AUTH" and f.severity == "critical" for f in findings)


def test_sudo_continuation_lines(tmp_path):
    findings = sudo(tmp_path, "alice ALL=(ALL) \\\n NOPASSWD: ALL\n")
    assert any(f.severity == "critical" and f.line == 1 for f in findings)


@pytest.mark.parametrize("line,severity", [
    ("Defaults timestamp_timeout=30", "medium"),
    ("Defaults timestamp_timeout=-1", "high"),
    ("Defaults:alice !authenticate", "high"),
    ("Defaults !use_pty", "low"),
    ('Defaults env_keep += "LD_PRELOAD"', "high"),
    ("Defaults timestamp_timeout=never", "medium"),
    ("alice ALL=(root) SETENV: /usr/bin/id", "medium"),
])
def test_sudo_authentication_settings(tmp_path, line, severity):
    findings = sudo(tmp_path, line + "\n")
    assert [f.severity for f in findings] == [severity]


def test_sudo_quoted_comma_in_defaults(tmp_path):
    assert sudo(tmp_path, 'Defaults env_keep="A,B", timestamp_timeout=5\n') == []


def test_sudo_included_directory_ignores_dotted_files(tmp_path):
    write(tmp_path, "sudoers.d/ignored.conf", "ALL ALL=(ALL) ALL\n")
    write(tmp_path, "sudoers.d/backup~", "ALL ALL=(ALL) ALL\n")
    write(tmp_path, "sudoers.d/active", "alice ALL=(ALL) NOPASSWD: ALL\n")
    findings = sudo(tmp_path, "#includedir /etc/sudoers.d\n")
    assert findings
    assert all(f.file.endswith("/active") for f in findings)


def test_sudo_missing_include_and_cycle(tmp_path):
    findings = sudo(tmp_path, "@include absent\n@includedir missing.d\n@include sudoers\n")
    messages = " ".join(f.message for f in findings)
    assert "file does not exist" in messages
    assert "directory does not exist" in messages
    assert "cycle" in messages


@pytest.mark.parametrize("line", ["this is invalid", "alice ALL=(root /usr/bin/id", "Defaults"])
def test_sudo_malformed_lines(tmp_path, line):
    assert "PARSE" in rules(sudo(tmp_path, line + "\n"))


def test_shadow_output_never_contains_hashes(capsys):
    for fmt in ("text", "json", "sarif"):
        code, out, err = run_cli(capsys, "--shadow", WEAK / "etc/shadow", "--format", fmt)
        assert code == 1
        assert "alice" in out
        assert "EXAMPLEHASHDONOTPRINT" not in out + err


def test_root_does_not_read_shadow_automatically():
    report = lnxcheck.Report()
    lnxcheck.check_root(report, WEAK)
    assert not any(f.endswith("/etc/shadow") for f in report.files)


@pytest.mark.parametrize("checker,text", [
    (lnxcheck.check_passwd, "broken:x:1\n"),
    (lnxcheck.check_shadow, "broken\n"),
])
def test_malformed_account_files(tmp_path, checker, text):
    report = lnxcheck.Report()
    checker(report, write(tmp_path, "accounts", text))
    assert [f.rule for f in report.findings] == ["PARSE"]


def test_empty_password_in_passwd(tmp_path):
    report = lnxcheck.Report()
    lnxcheck.check_passwd(report, write(tmp_path, "passwd", "guest::1001:1001::/home/guest:/bin/sh\n"))
    assert [f.rule for f in report.findings] == ["ACCT-EMPTY"]


def test_journald_dropin_overrides_main_file(tmp_path):
    write(tmp_path, "etc/systemd/journald.conf", "[Journal]\nStorage=volatile\n")
    write(tmp_path, "etc/systemd/journald.conf.d/90.conf", "[Journal]\nStorage=persistent\nSystemMaxUse=1G\n")
    report = lnxcheck.Report()
    lnxcheck.check_root(report, tmp_path)
    assert not any(f.rule.startswith("LOG-") for f in report.findings)


@pytest.mark.parametrize("text,rule", [
    ("[Journal]\nSystemMaxUse=1G\n", "LOG-JOURNAL"),
    ("not a section\n", "PARSE"),
    ("[Other]\nStorage=persistent\n", "LOG-JOURNAL"),
])
def test_journald_missing_or_invalid_settings(tmp_path, text, rule):
    report = lnxcheck.Report()
    lnxcheck.check_journald(report, [write(tmp_path, "journald.conf", text)])
    assert rule in rules(report.findings)


def test_audit_parent_directory_and_field_rules(tmp_path):
    path = write(tmp_path, "a.rules", "-w /etc/ -p wa -k etc\n")
    report = lnxcheck.Report()
    lnxcheck.check_audit(report, [path])
    assert report.findings == []
    path.write_text(
        "-a always,exit -F dir=/etc -F perm=wa -k etc\n"
        "-w\n", encoding="utf-8")
    report = lnxcheck.Report()
    lnxcheck.check_audit(report, [path])
    assert [f.rule for f in report.findings] == ["PARSE"]


def test_permissions_check_reports_writable_file(tmp_path):
    path = write(tmp_path, "etc/passwd", "root:x:0:0::/root:/bin/sh\n")
    path.chmod(0o666)
    report = lnxcheck.Report()
    lnxcheck.check_root(report, tmp_path, permissions=True)
    assert any(f.rule == "FS-PERM" and "0666" in f.message for f in report.findings)
    assert any("not found under root" in f.message for f in report.findings)


@pytest.mark.parametrize("fail_on,expected", [
    ("none", 0), ("critical", 1), ("high", 1), ("low", 1),
])
def test_cli_failure_threshold_on_weak_root(capsys, fail_on, expected):
    code, _, _ = run_cli(capsys, "--root", WEAK, "--fail-on", fail_on)
    assert code == expected


def test_cli_info_threshold(capsys):
    assert run_cli(capsys, "--root", GOOD)[0] == 0
    assert run_cli(capsys, "--root", GOOD, "--fail-on", "info")[0] == 1


def test_json_output_is_sorted_and_counted(capsys):
    code, out, _ = run_cli(capsys, "--root", WEAK, "--format", "json")
    data = json.loads(out)
    assert code == 1
    assert data["tool"] == "lnxcheck"
    assert sum(data["summary"].values()) == len(data["findings"])
    ranks = [lnxcheck.RANK[f["severity"]] for f in data["findings"]]
    assert ranks == sorted(ranks)


def test_sarif_output(capsys):
    _, out, _ = run_cli(capsys, "--root", WEAK, "--format", "sarif")
    data = json.loads(out)
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    declared = run["tool"]["driver"]["rules"]
    assert run["results"]
    for result in run["results"]:
        assert declared[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("file://")


def test_text_output_escapes_control_characters(tmp_path, capsys):
    path = write(tmp_path, "s.conf", "bad\x1b[31m\n")
    _, out, _ = run_cli(capsys, "--sysctl", path)
    assert "\x1b" not in out
    assert lnxcheck.clean("a\x1bb") == "a\\x1bb"


@pytest.mark.parametrize("kind", ["missing", "directory", "binary", "oversized"])
def test_input_errors_return_two(tmp_path, capsys, kind):
    path = tmp_path / "input"
    if kind == "directory":
        path.mkdir()
    elif kind == "binary":
        path.write_bytes(b"\xff\xfe\x00")
    elif kind == "oversized":
        path.write_bytes(b"a" * (lnxcheck.MAX_BYTES + 1))
    code, out, err = run_cli(capsys, "--fstab", path)
    assert code == 2
    assert out == ""
    assert err.startswith("lnxcheck:")


def test_bad_root_directories(tmp_path, capsys):
    assert run_cli(capsys, "--root", tmp_path / "missing")[0] == 2
    assert run_cli(capsys, "--root", tmp_path)[0] == 2


@pytest.mark.parametrize("args", [[], ["--check-permissions", "--fstab", "x"]])
def test_cli_requires_input(args, capsys):
    with pytest.raises(SystemExit) as exc:
        lnxcheck.main(args)
    assert exc.value.code == 2


def test_checker_does_not_modify_inputs(capsys):
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in GOOD.rglob("*") if p.is_file()}
    run_cli(capsys, "--root", GOOD)
    after = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in GOOD.rglob("*") if p.is_file()}
    assert before == after


def test_checker_imports_no_network_or_process_modules():
    tree = ast.parse((ROOT / "tools/lnxcheck.py").read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not imported & {"socket", "subprocess", "urllib", "http", "requests", "ftplib", "asyncio", "ctypes"}
