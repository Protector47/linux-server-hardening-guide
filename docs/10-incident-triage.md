# Incident triage on a Linux host

This guide is for the owner or administrator of a server who suspects unauthorized access or an unexpected change. It covers the first checks and how to preserve evidence. Follow your organization's incident response plan and contact the incident lead early.

## Record the start

Write down who reported the problem, when it was noticed, the hostname, and the current time in UTC. Keep a timeline of every action you take.

~~~bash
date -u
hostnamectl
uptime -s
who
w
~~~

Decide with the incident lead whether to isolate the host from the network. Prefer isolating it through an upstream firewall or cloud security group, while keeping console access. Do not power the server off unless the incident lead asks you to, because memory contents and running processes are lost.

Do not start by applying hardening changes. Changing accounts, deleting files, or rebuilding an AIDE baseline can destroy evidence and hide what happened.

## Collect volatile state

If the host may be compromised, its own commands may have been altered. For a serious incident, collect from trusted tools or take a provider snapshot and disk image first. For an initial review, save the output to storage outside the suspect host where possible.

Create a root-only working directory on separate media, or write to a protected local directory if nothing else is available:

~~~bash
sudo install -d -m 0700 /root/triage
sudo sh -c 'umask 077; date -u > /root/triage/started.txt'
~~~

Collect processes, connections, and logged-in users:

~~~bash
sudo ps auxww --sort=start_time
sudo ss -alntup
sudo ss -antp
ip -br address
ip route
sudo lsof -nP -i
sudo lsmod
~~~

Use the commands available on the host. Installing new diagnostic packages changes the disk.

Look for processes running from temporary directories or from deleted files:

~~~bash
sudo ls -l /proc/[0-9]*/exe 2>/dev/null | grep -E '/tmp/|/var/tmp/|/dev/shm/|\(deleted\)'
~~~

Some legitimate processes remain mapped to deleted executables after a package upgrade. Compare the process and file with recent package updates before drawing a conclusion.

## Accounts and access

~~~bash
sudo cp -a /etc/passwd /etc/group /etc/shadow /etc/sudoers /etc/sudoers.d /root/triage/
awk -F: '$3 == 0 {print}' /etc/passwd
sudo passwd -S -a
last -a | head -n 50
sudo lastb -a | head -n 50
~~~

The copied shadow file contains password hashes. Restrict access to the triage directory.

Review SSH keys and configuration:

~~~bash
sudo ls -la /root/.ssh /home/*/.ssh
sudo /usr/sbin/sshd -t
sudo grep -RniE '^(PermitRootLogin|PasswordAuthentication|AuthorizedKeysFile|Match|AllowUsers|AllowGroups)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d
~~~

Compare authorized keys with the keys recorded for each user. `sshd -t` checks syntax; use `sshd -T` to print effective global settings.

## Logs

~~~bash
sudo journalctl --list-boots --no-pager
sudo journalctl -u ssh -u sshd --since "-48 hours" --no-pager
sudo journalctl --since "-48 hours" --no-pager _COMM=sudo
sudo ausearch -k identity -ts yesterday
sudo aureport --auth --summary
~~~

On hosts with rsyslog, authentication events are usually in `/var/log/auth.log` on Debian and Ubuntu and `/var/log/secure` on the RHEL family.

Check the remote log collector too. Gaps in local logs, stopped logging services, or a sudden change in audit status are useful indicators. Compare timestamps using UTC and note any clock drift.

## Persistence

Review scheduled jobs, services, and startup configuration:

~~~bash
sudo ls -la /etc/cron* /var/spool/cron /var/spool/cron/crontabs /etc/systemd/system /etc/systemd/system/*.d
systemctl list-timers --all --no-pager
systemctl list-unit-files --state=enabled --no-pager
sudo ls -la /etc/ld.so.preload /etc/profile.d /etc/pam.d
sudo nft list ruleset
getenforce 2>/dev/null || true
sudo aa-status 2>/dev/null | head -n 20
~~~

Some of these paths do not exist on every distribution. `ls` reporting a missing path is not itself a finding.

## File changes

Save the existing AIDE report and run a check without updating the database:

Write the report into the protected directory:

~~~bash
sudo sh -c 'umask 077; aide --check > /root/triage/aide-check.txt 2>&1'
sudo dpkg --verify
sudo rpm -Va
~~~

Run only the package verification command for the host's package manager. Running the offline checker also shows current configuration weaknesses:

~~~bash
sudo python3 tools/lnxcheck.py --root / --fail-on none --format json > lnxcheck.json
~~~

## Preserve and hand over

Copy evidence to approved storage. Record hashes so later copies can be checked:

~~~bash
sudo sha256sum /root/triage/* 2>/dev/null
~~~

Give the incident lead the timeline, the collected files, and the list of accounts or keys that may have been exposed.

## Recover

If you confirm unauthorized root access, rebuild the server from a trusted image. Restore data from a backup taken before the compromise, and check that backup for the same changes. Rotate credentials that were present on the host, including SSH host keys, user keys, and application credentials.

Apply the current hardening baseline to the rebuilt server, create a new integrity baseline, and reconnect it only after the owner signs off. Keep the original evidence until the incident is closed.
