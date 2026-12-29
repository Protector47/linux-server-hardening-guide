# Patching and package sources

Covers LNX-17 through LNX-21.

## Inventory before updating

~~~bash
cat /etc/os-release
uname -a
~~~

Keep a list of servers with owner, release, support end date, and whether the server is reachable from the internet. Upgrade before the vendor ends support. If a vendor application prevents an upgrade, isolate that server as far as possible and set a date to replace it.

## Debian and Ubuntu

~~~bash
sudo apt update
sudo apt upgrade
sudo apt install unattended-upgrades
~~~

Review the packages apt proposes before confirming. Kernel updates and some library updates need a reboot.

Create or edit `/etc/apt/apt.conf.d/20auto-upgrades`:

~~~text
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
~~~

Read `/etc/apt/apt.conf.d/50unattended-upgrades`. Keep the security origin for your distribution enabled. Ubuntu commonly enables both security and general updates; decide whether general updates should install automatically or during a maintenance window.

Test the configuration without installing:

~~~bash
sudo unattended-upgrade --dry-run --debug
systemctl list-timers --all 'apt-*'
~~~

The timer output and `/var/log/unattended-upgrades/unattended-upgrades.log` show whether updates actually run.

Check for held packages and pending reboots:

~~~bash
apt-mark showhold
ls /var/run/reboot-required
~~~

Automatic reboots are reasonable for servers behind a load balancer, if the application starts cleanly. Set `Unattended-Upgrade::Automatic-Reboot` only after agreeing on a time window.

## RHEL, AlmaLinux, and Rocky Linux

~~~bash
sudo dnf upgrade --refresh
sudo dnf install dnf-automatic
~~~

Edit `/etc/dnf/automatic.conf`:

~~~ini
[commands]
upgrade_type = security
download_updates = yes
apply_updates = yes

[emitters]
emit_via = stdio
~~~

Enable the timer that matches the release:

~~~bash
systemctl list-unit-files 'dnf-automatic*'
sudo systemctl enable --now dnf-automatic.timer
~~~

Some releases use `dnf-automatic-install.timer`. Read the package documentation if both exist, and enable only one. On RHEL, make sure the system is registered and can reach the update repositories. Security-only updates require repository metadata that marks security errata; confirm that your mirror provides it.

Check pending updates and reboot requirements:

~~~bash
sudo dnf updateinfo list --security
sudo dnf needs-restarting -r
~~~

Older systems may provide `needs-restarting` through `dnf-utils` or `yum-utils`. Do not hold kernel packages indefinitely. Keep at least one previous kernel so you can boot it if a new kernel fails.

## Deadlines

Use deadlines that match the exposure of the server. The catalog suggests 72 hours for vulnerabilities known to be exploited and 14 days for other high severity fixes. Apply a critical fix sooner if the affected service is internet-facing.

If a patch cannot be installed, write down the reason, any compensating restriction such as a firewall rule, and a new date.

## Repository trust

On Debian and Ubuntu, prefer deb822 sources in `/etc/apt/sources.list.d/<name>.sources`:

~~~text
Types: deb
URIs: https://packages.example.com/debian
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/example-vendor.gpg
~~~

Import the vendor key only after comparing its fingerprint with a value obtained from the vendor through a separate trusted channel. `apt-key` is deprecated because it trusts a key for all repositories.

Look for disabled signature checks:

~~~bash
grep -RniE 'trusted[ =]+yes|allow-insecure|AllowUnauthenticated' /etc/apt/sources.list /etc/apt/sources.list.d /etc/apt/apt.conf.d 2>/dev/null
~~~

On the RHEL family, set in `/etc/dnf/dnf.conf`:

~~~ini
[main]
gpgcheck=1
~~~

Individual repository sections can override the global value. Check them:

~~~bash
grep -RniE '^[[:space:]]*(gpgcheck|repo_gpgcheck|gpgkey|enabled)[[:space:]]*=' /etc/yum.repos.d /etc/dnf/dnf.conf
~~~

`gpgcheck=1` verifies package signatures. `repo_gpgcheck=1` also verifies repository metadata when the repository signs it.

Install software from distribution packages where possible. If you must install software another way, verify its signature or checksum and record how it will be updated.

## Cleanup

Preview removals before applying them:

~~~bash
sudo apt-get -s autoremove
sudo dnf repoquery --unneeded --installed --qf '%{name}'
~~~

Remove legacy remote access daemons such as telnet and rsh servers entirely rather than only stopping them.
