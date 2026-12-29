# Accounts, sudo, and PAM

Covers LNX-01 through LNX-08.

## Accounts

List local accounts and the groups that grant elevated access:

~~~bash
getent passwd
getent group sudo wheel admin docker lxd adm systemd-journal
sudo passwd -S -a
~~~

Create a named administrator for a host that uses local accounts:

~~~bash
sudo groupadd --force linux-admins
sudo useradd --create-home --shell /bin/bash --groups linux-admins alice
sudo passwd alice
~~~

If the user already exists, use `sudo usermod -aG linux-admins alice`. The `-a` matters: without it, usermod replaces the user's supplementary groups. Set a sudo password for the account even if SSH login uses keys.

The linux-admins group in this repository controls SSH login only. Give sudo separately, so you can allow a user to log in without making that user a root administrator.

When someone leaves, collect any files that must be retained, then disable the account:

~~~bash
sudo usermod --lock --expiredate 1 alice
sudo pkill -KILL -u alice
~~~

Check running user services and cron jobs as well. Remove the person's keys from any shared authorized_keys files, including root's.

Only root should have UID 0. Accounts for daemons should use nologin and have no password.

## Sudo

Edit sudoers only with visudo. It locks the file and checks syntax before saving.

~~~bash
sudo visudo -c
sudo visudo -f /etc/sudoers.d/60-linux-admins
sudo chmod 0440 /etc/sudoers.d/60-linux-admins
~~~

Filenames under `/etc/sudoers.d/` must not contain a dot or end in a tilde. Sudo ignores those files.

Example defaults are in [examples/rootfs/etc/sudoers](../examples/rootfs/etc/sudoers). Do not replace the whole sudoers file on an existing server without comparing it. Put local defaults in a separate drop-in instead:

~~~text
Defaults env_reset
Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
Defaults use_pty
Defaults timestamp_timeout=5
~~~

Sudo applies the last matching rule, so a later drop-in can undo an earlier restriction. Read every included file.

When delegating commands, specify the full path and the permitted arguments. Check whether the permitted program can run other programs. Editors, pagers, interpreters, archive tools, and many package managers can start a shell. A user who can edit a service unit or write to a script that root runs also has root access.

`sudo -l -U alice` shows the effective permissions. Existing cloud images often contain a NOPASSWD rule for the default cloud user. Review that rule and remove it once another administrator login works.

If automation requires NOPASSWD, restrict it to specific commands and a dedicated account, and record the exception.

## Password quality

Debian and Ubuntu:

~~~bash
sudo apt install libpam-pwquality
sudo pam-auth-update
~~~

RHEL, AlmaLinux, and Rocky Linux:

~~~bash
sudo dnf install libpwquality
authselect current
~~~

If the pwquality PAM module is missing on the RHEL family, check which package provides it with `dnf provides '*/pam_pwquality.so'`.

Set these values in `/etc/security/pwquality.conf`:

~~~ini
minlen = 14
minclass = 0
retry = 3
enforce_for_root
~~~

A minimum length without forced character classes allows long passphrases. Adjust this to your organization's policy. `enforce_for_root` makes the same checks apply when root sets a password.

Do not require users to change passwords on an arbitrary short schedule if there is no sign of compromise. Disable or reset credentials when an account may have been exposed.

## Failed authentication limits

On the RHEL family with authselect:

~~~bash
sudo authselect enable-feature with-faillock
authselect check
~~~

Run `authselect current` first. If the host uses a custom profile or manually edited PAM files, enabling a profile can replace those edits.

Set the lockout values in `/etc/security/faillock.conf`:

~~~ini
[default]
deny = 5
fail_interval = 900
unlock_time = 900
~~~

Older releases use the same key and value lines without the `[default]` section. Check the faillock.conf manual page.

On Debian and Ubuntu, pam_faillock is included with the PAM modules. Enable it through `pam-auth-update` if the installed package provides a profile, or add the module to the authentication stack following the distribution documentation. Keep the preauth, authfail, and authsucc parts consistent; adding only one line can prevent the counter from working.

Test with a noncritical account from a second session while the console remains open. To see and clear a user's failures:

~~~bash
sudo faillock --user alice
sudo faillock --user alice --reset
~~~

Avoid `even_deny_root` unless you have a tested console recovery procedure. Otherwise repeated failures can lock root out of the console too.
