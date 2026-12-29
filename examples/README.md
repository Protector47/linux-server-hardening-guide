# Baseline examples

Read the matching guide before installing any example. All addresses are documentation ranges.

| File | Use |
| --- | --- |
| [rootfs/etc/ssh/sshd_config](rootfs/etc/ssh/sshd_config) | Shows where the SSH include belongs. Keep your existing main file if it already has this include. |
| [rootfs/etc/ssh/sshd_config.d/00-hardening.conf](rootfs/etc/ssh/sshd_config.d/00-hardening.conf) | SSH drop-in. Requires the linux-admins group. |
| [rootfs/etc/sysctl.d/90-hardening.conf](rootfs/etc/sysctl.d/90-hardening.conf) | Kernel settings for a server that does not route traffic. |
| [rootfs/etc/fstab](rootfs/etc/fstab) | Illustrative mount options. Do not install this file. |
| [rootfs/etc/sudoers](rootfs/etc/sudoers) and [rootfs/etc/sudoers.d/](rootfs/etc/sudoers.d/) | Sudo examples. Install individual drop-ins only after checking them with visudo. |
| [rootfs/etc/audit/rules.d/60-hardening.rules](rootfs/etc/audit/rules.d/60-hardening.rules) | Audit watches for identity, privilege, and system configuration. |
| [rootfs/etc/systemd/journald.conf.d/90-hardening.conf](rootfs/etc/systemd/journald.conf.d/90-hardening.conf) | Persistent journal with size and retention limits. |
| [nftables/host-filter.nft](nftables/host-filter.nft) | nftables rules for a web server. |
| [aide/aide.conf](aide/aide.conf) | Standalone file integrity configuration. |
| [install-baseline.sh](install-baseline.sh) | Shell installer for four drop-ins. Dry run by default. |
| [ansible/baseline.yml](ansible/baseline.yml) | Ansible playbook that installs the same four drop-ins. |

## Shell installer

~~~bash
mkdir /tmp/lnx-stage
./examples/install-baseline.sh --dest /tmp/lnx-stage
./examples/install-baseline.sh --dest /tmp/lnx-stage --apply
~~~

Without `--dest`, the script targets the current machine. Applying changes to `/` requires root. The script checks all destination files before writing, leaves identical files unchanged apart from their permissions, and stops if an existing file differs. It does not restart services.

## Ansible

~~~bash
ansible-playbook -i inventory.ini examples/ansible/baseline.yml --limit test-server --check --diff
ansible-playbook -i inventory.ini examples/ansible/baseline.yml --limit test-server
~~~

The inventory group must be `linux_servers`. The preflight check expects the `linux-admins` group to list its members in the group database entry. If membership is managed only through each user's primary group, adjust that check. The playbook runs on one host at a time and leaves service reloads to the operator.
