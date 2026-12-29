# Server build sign-off checklist

| Field | Value |
| --- | --- |
| Hostname | |
| Environment | |
| Distribution and release | |
| System owner | |
| Built by | |
| Date | |

## Pre-release checks

| Check | Done | Notes |
| --- | --- | --- |
| Console or recovery access tested | | |
| Supported distribution release installed | | |
| All available security updates installed | | |
| Automatic security updates enabled | | |
| Administrator login tested in a new SSH session | | |
| Firewall rules checked after reboot | | |
| Time synchronization confirmed | | |
| Logs received by the remote collector | | |
| SELinux or AppArmor enforcing | | |
| AIDE baseline created and copied off the host | | |
| Backup completed and a restore tested | | |
| Server added to inventory, monitoring, and patch groups | | |

## Control areas

| Area | Controls | Result (pass, fail, exception) | Evidence or exception ID |
| --- | --- | --- | --- |
| Accounts, sudo, and PAM | LNX-01 to LNX-08 | | |
| SSH | LNX-09 to LNX-16 | | |
| Patching and package sources | LNX-17 to LNX-21 | | |
| Filesystems, mounts, and permissions | LNX-22 to LNX-27 | | |
| Kernel parameters | LNX-28 to LNX-32 | | |
| Services and host firewall | LNX-33 to LNX-38 | | |
| Logging, auditing, and time | LNX-39 to LNX-45 | | |
| Mandatory access control | LNX-46 to LNX-48 | | |
| File integrity | LNX-49 to LNX-50 | | |
| Boot loader and disk protection | LNX-51 to LNX-53 | | |
| Container runtime basics on the host | LNX-54 to LNX-56 | | |
| Backups and recovery | LNX-57 to LNX-60 | | |

## Reboot test

| Field | Value |
| --- | --- |
| Reboot completed at | |
| Services healthy after reboot | |
| Checker command and output location | |
| Remaining critical or high findings | |

## Sign-off

| Role | Name | Date |
| --- | --- | --- |
| Administrator | | |
| System owner | | |
| Security reviewer | | |
