<p align="center">
  <img src="assets/banner.svg" alt="Linux Server Hardening Guide" width="100%">
</p>

# Linux Server Hardening Guide

[![CI](https://github.com/Protector47/linux-server-hardening-guide/actions/workflows/ci.yml/badge.svg)](https://github.com/Protector47/linux-server-hardening-guide/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Hardening controls and configuration examples for owners of Ubuntu, Debian, RHEL, AlmaLinux, and Rocky Linux servers. The repository contains 60 controls, 10 guides, baseline configuration files, and an offline checker written with the Python standard library.

Start with one test server and make sure you have console access. SSH, PAM, and firewall changes can lock you out.

## Contents

- [Quick start](#quick-start)
- [Controls](#controls)
- [Guides](#guides)
- [Offline checker](#offline-checker)
- [Templates](#templates)
- [Checks](#checks)
- [Scope](#scope)
- [License](#license)

## Quick start

~~~bash
git clone https://github.com/Protector47/linux-server-hardening-guide.git
cd linux-server-hardening-guide
python3 tools/lnxcheck.py --root examples/rootfs
~~~

Follow [the rollout guide](docs/01-rollout.md) to apply changes. Review every file in [examples/](examples/README.md) before copying it to a server.

## Controls

Each control has a rationale, implementation steps, read-only verification commands, and references to CIS Benchmark sections, DISA STIGs, or NIST SP 800-53. The references name sections and control identifiers only. This guide is independent and is not a copy of those benchmarks.

| Area | Controls | Critical | High | Medium | Low |
| --- | --- | ---: | ---: | ---: | ---: |
| [Accounts, sudo, and PAM](controls/01-accounts-sudo-pam.yaml) | LNX-01 to LNX-08 | 2 | 3 | 3 | 0 |
| [SSH](controls/02-ssh.yaml) | LNX-09 to LNX-16 | 1 | 3 | 4 | 0 |
| [Patching and package sources](controls/03-patching-packages.yaml) | LNX-17 to LNX-21 | 2 | 2 | 0 | 1 |
| [Filesystems, mounts, and permissions](controls/04-filesystem.yaml) | LNX-22 to LNX-27 | 1 | 1 | 3 | 1 |
| [Kernel parameters](controls/05-kernel.yaml) | LNX-28 to LNX-32 | 0 | 1 | 4 | 0 |
| [Services and host firewall](controls/06-services-firewall.yaml) | LNX-33 to LNX-38 | 1 | 3 | 2 | 0 |
| [Logging, auditing, and time](controls/07-logging-time.yaml) | LNX-39 to LNX-45 | 0 | 4 | 3 | 0 |
| [Mandatory access control](controls/08-mac.yaml) | LNX-46 to LNX-48 | 0 | 2 | 1 | 0 |
| [File integrity](controls/09-integrity.yaml) | LNX-49 to LNX-50 | 0 | 0 | 2 | 0 |
| [Boot loader and disk protection](controls/10-boot.yaml) | LNX-51 to LNX-53 | 0 | 0 | 3 | 0 |
| [Container runtime basics on the host](controls/11-containers.yaml) | LNX-54 to LNX-56 | 1 | 2 | 0 | 0 |
| [Backups and recovery](controls/12-backups.yaml) | LNX-57 to LNX-60 | 0 | 2 | 2 | 0 |

Some verification commands apply to only one distribution family. Run the command that matches your server.

## Guides

1. [Rollout order, container hosts, and backups](docs/01-rollout.md)
2. [Accounts, sudo, and PAM](docs/02-accounts-sudo-pam.md)
3. [SSH server](docs/03-ssh.md)
4. [Patching and package sources](docs/04-patching.md)
5. [Filesystems, kernel parameters, and boot](docs/05-filesystem-kernel-boot.md)
6. [Services and host firewall](docs/06-firewall.md)
7. [Logging, auditd, and time synchronization](docs/07-logging-auditd.md)
8. [SELinux and AppArmor](docs/08-selinux-apparmor.md)
9. [File integrity with AIDE](docs/09-file-integrity.md)
10. [Incident triage](docs/10-incident-triage.md)

## Offline checker

`tools/lnxcheck.py` needs Python 3.10 or later and no extra packages. It only reads local files. It does not run commands, change configuration, or connect to other machines.

~~~bash
# Check a copied directory tree that contains etc/
python3 tools/lnxcheck.py --root /path/to/copied-root

# Check individual files
python3 tools/lnxcheck.py --sshd /path/to/sshd_config --fstab /path/to/fstab
python3 tools/lnxcheck.py --sysctl /path/to/90-hardening.conf --sudoers /path/to/sudoers

# JSON or SARIF output
python3 tools/lnxcheck.py --root tests/fixtures/weak --format json
python3 tools/lnxcheck.py --root tests/fixtures/weak --format sarif > report.sarif

# Check the current machine; reading some files requires root
sudo python3 tools/lnxcheck.py --root / --check-permissions
~~~

Supported files are sshd_config, sysctl files, fstab, sudoers, journald configuration, audit rules, passwd, and shadow. Shadow is read only when you pass `--shadow`, and the checker never prints password hashes.

The checker follows the precedence rules of each format. SSH uses the first value and applies Match overrides. Sysctl and journald use the later value. In root mode, drop-ins with the same filename in `/etc` override vendor files, and files are then applied in filename order. `/etc/sysctl.conf` is applied last unless it was already read through a link.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | No findings at or above the failure threshold |
| 1 | Findings at or above the threshold, medium by default |
| 2 | Input or usage error |

Use `--fail-on` to change the threshold. A clean report does not prove that the running system uses the same settings. Confirm effective SSH settings with `sshd -T`, kernel settings with `sysctl`, and mounts with `findmnt`. The checker does not evaluate every conditional combination of SSH Match blocks or every sudoers alias type.

## Templates

- [Exception request](templates/exception-request.md)
- [Server build sign-off checklist](templates/server-build-signoff.md)
- [Hardening evidence record](templates/hardening-evidence.md)

## Checks

~~~bash
python3 -m pip install -r requirements.txt
python3 scripts/validate_catalog.py
python3 scripts/check_dashes.py
python3 scripts/check_links.py
python3 -m pytest -q
~~~

## Scope

This guide covers the operating system of a Linux server. Kubernetes clusters, databases, TLS certificates and PKI, application secrets, CI/CD pipelines, and cloud accounts are outside its scope.

## License

[MIT](LICENSE). Copyright (c) 2026 Muhammad Asim Shahzad / Protector47.

Maintained by [Protector47](https://github.com/Protector47)
https://www.protector47.com/
