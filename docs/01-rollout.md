# Rollout order

This order puts recovery and updates first, then access controls, then monitoring. Try every step on a test server or one noncritical host. Keep a record of each change in [the evidence template](../templates/hardening-evidence.md).

The commands in this guide assume systemd and current releases: Ubuntu 22.04 or 24.04, Debian 12, RHEL 8 or 9, and the matching AlmaLinux and Rocky Linux releases. Check the manual page on your host before copying a command to an older release.

## Before changing anything

**Step 1.** Confirm that you can open the serial console, hypervisor console, or provider recovery console. Test logging in through it.

**Step 2.** Take a backup and confirm that it can be restored. A snapshot is useful for rollback but is not the only backup.

**Step 3.** Record the current state:

~~~bash
cat /etc/os-release
uname -r
sudo ss -lntup
systemctl list-units --type=service --state=running --no-pager
sudo nft list ruleset
sudo /usr/sbin/sshd -T
~~~

**Step 4.** Run the offline checker on a copy of the configuration or on the host itself:

~~~bash
sudo python3 tools/lnxcheck.py --root / --format json --fail-on none > before.json
~~~

The report contains local configuration details. Store it where only administrators can read it.

**Step 5.** Save a copy of the files you plan to edit, with their permissions and SELinux labels:

~~~bash
sudo tar --acls --xattrs --selinux -czpf /root/pre-hardening-etc.tar.gz /etc
sudo chmod 600 /root/pre-hardening-etc.tar.gz
~~~

That archive contains password hashes and host keys. Delete it securely according to your retention policy when the change is closed, or move it to protected backup storage.

## Order of changes

| Step | Work | Controls |
| --- | --- | --- |
| 1 | Confirm backups, patch the server, remove unsupported or unused software | LNX-17 to LNX-21, LNX-33, LNX-57 to LNX-59 |
| 2 | Set up time synchronization, persistent logs, and remote logging | LNX-39 to LNX-41, LNX-45 |
| 3 | Create named accounts, configure sudo and PAM | LNX-01 to LNX-08 |
| 4 | Apply SSH restrictions and test a new login | LNX-09 to LNX-16 |
| 5 | Enable the host firewall and restrict listening services | LNX-34 to LNX-38 |
| 6 | Apply kernel settings and file permissions | LNX-22 to LNX-32 |
| 7 | Enable audit rules and review mandatory access control | LNX-42 to LNX-44, LNX-46 to LNX-48 |
| 8 | Protect the boot process and create the file integrity baseline | LNX-49 to LNX-53 |
| 9 | Review container runtime access if a runtime is installed | LNX-54 to LNX-56 |

Check the PAM stack and the firewall early in a test environment because both can lock out every administrator. Mount changes are easiest during installation.

## Install the drop-in examples

Read [examples/README.md](../examples/README.md) first. Create the `linux-admins` group and add the administrators before installing the SSH drop-in.

~~~bash
./examples/install-baseline.sh
sudo ./examples/install-baseline.sh --apply
~~~

The first command only prints what it would do. The second writes four drop-in files and does not reload any service. It stops without writing if an existing destination file has different content.

Then apply each area separately:

~~~bash
sudo /usr/sbin/sshd -t
sudo sysctl -p /etc/sysctl.d/90-hardening.conf
sudo systemctl restart systemd-journald
sudo augenrules --load
~~~

Reload SSH only after the syntax check passes. Use `sudo systemctl reload ssh` on Debian and Ubuntu or `sudo systemctl reload sshd` on the RHEL family. Keep the current session open and test a new one.

## Container hosts

If the server runs containers outside a cluster, review the runtime on the host itself.

- LNX-54: limit who can reach the runtime socket. `getent group docker` lists local members.
- LNX-55: make sure the runtime API is not listening on TCP without authentication. Check published ports with `docker ps` and `ss -lntp`, because published ports may not follow the ufw input rules.
- LNX-56: inspect each running container's settings:

~~~bash
docker inspect --format '{{.Name}} privileged={{.HostConfig.Privileged}} user={{.Config.User}}' $(docker ps -q)
~~~

Use `podman` in place of `docker` on Podman hosts. Skip this section if no container runtime is installed and record the controls as not applicable.

Run `sysctl` changes carefully on container hosts. Disabling IP forwarding breaks the usual bridge networking.

## Backups and retirement

LNX-57 to LNX-59 apply before the first hardening change and remain part of normal operation. Restore at least one server into an isolated network and time the process.

When a server is retired, follow LNX-60: revoke its host identity and access, remove it from monitoring, patching, and backup schedules, and sanitize its storage.

## Finish and repeat

Reboot the test server during a maintenance window. Check that the application starts, that you can log in, and that logs still arrive at the collector. Rerun the checker and compare the result with the earlier report.

Complete [the server build sign-off checklist](../templates/server-build-signoff.md). For any control you cannot apply, file [an exception request](../templates/exception-request.md) with an owner and an expiry date.

Repeat the checker after package upgrades that replace configuration files. Package managers sometimes install `.rpmnew`, `.rpmsave`, or `.dpkg-dist` files instead of changing the active configuration.
