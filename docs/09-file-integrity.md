# File integrity with AIDE

Covers LNX-49 and LNX-50.

## Install

~~~bash
# Debian and Ubuntu
sudo apt install aide aide-common

# RHEL, AlmaLinux, Rocky Linux
sudo dnf install aide
~~~

Install AIDE and create the first database only after the server is built, patched, and checked. A baseline taken from an already compromised server records the compromised state as normal.

## Configuration

Debian and Ubuntu keep the default configuration under `/etc/aide/`. On RHEL, AlmaLinux, and Rocky Linux, the default file is `/etc/aide.conf`.

A small standalone configuration is available in [examples/aide/aide.conf](../examples/aide/aide.conf). It watches authentication files, boot files, service definitions, and system binaries. It is a starting point; the distribution's default configuration usually covers more paths and is fine if you keep it.

~~~bash
sudo aide --version
sudo aide --config-check
~~~

Some older AIDE versions do not support `--config-check`. If the option is rejected, run the initialization on the test host and read its errors.

## Initialize

Debian and Ubuntu:

~~~bash
sudo aideinit
sudo ls -l /var/lib/aide
~~~

Depending on the release, `aideinit` writes the database directly or asks you to move `aide.db.new` into place. Read its output.

RHEL family, using the default configuration:

~~~bash
sudo aide --init
sudo cp -a /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz
~~~

Check the `database_in` and `database_out` paths in your configuration before copying. AIDE 0.16 and later use `database_in`; very old versions used `database=`.

If you use the standalone example, keep the same `--config` argument for every command:

~~~bash
sudo aide --config /etc/aide-local.conf --init
sudo mv /var/lib/aide-local/aide.db.new /var/lib/aide-local/aide.db
~~~

## Check

~~~bash
sudo aide --check
echo "exit status: $?"
~~~

AIDE returns 0 when nothing changed. Other values indicate changed, added, or removed files, or an error. See the exit status section of the aide manual for your version. Send reports to the administrators rather than leaving them only on the server.

Schedule the check every day. Debian and Ubuntu may install a cron job or systemd timer with the package:

~~~bash
systemctl list-timers --all --no-pager | grep -i aide
ls -l /etc/cron.daily /etc/cron.d | grep -i aide
~~~

On the RHEL family, create a systemd service and timer, or add a root cron job:

~~~text
30 2 * * * /usr/sbin/aide --check >> /var/log/aide-check.log 2>&1
~~~

Add that line to root's crontab with `sudo crontab -e`. Make sure cron delivers mail or that another monitor reads the report. Rotate `/var/log/aide-check.log` and keep it readable only by root.

## Update the baseline

1. Run `aide --check` and save the report.
2. Compare each change with the approved patch or configuration change.
3. Investigate anything you cannot explain. Do not refresh the database to clear an unexplained alert.
4. Create the updated database with `aide --update`. This writes a new database and also reports differences.
5. Move the new database into the active location.
6. Copy the new database and the report to separate storage.

## Protect the baseline

Keep a copy of the database outside the server, in storage that the server cannot overwrite. You can boot a trusted rescue environment and compare the disk against that copy if you suspect the host itself was altered.

Package verification is a separate check:

~~~bash
# Debian and Ubuntu
sudo dpkg --verify

# RHEL, AlmaLinux, Rocky Linux
sudo rpm -Va
~~~

Changes to configuration files are expected if an administrator edited them. A changed system binary needs an explanation. Neither check proves that a running host is clean, because root can modify the verification tools too.
