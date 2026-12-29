# Services and host firewall

Covers LNX-33 through LNX-38.

## Find what is listening

~~~bash
sudo ss -lntup
systemctl list-units --type=service --state=running --no-pager
systemctl list-sockets --no-pager
~~~

Write down each listener, the process that owns it, and who needs to reach it. Stop and disable services that are not needed:

~~~bash
sudo systemctl disable --now avahi-daemon.service avahi-daemon.socket
~~~

If a service is needed only locally, change its configuration to listen on `127.0.0.1` or `::1`.

## Choose one manager

| Distribution | Common choice |
| --- | --- |
| Ubuntu | ufw |
| Debian | nftables or ufw |
| RHEL, AlmaLinux, Rocky Linux | firewalld |

Use one of the three examples below. Replace `192.0.2.0/24` and `2001:db8:10::/64` with your actual management networks. Keep a console session available.

Before changing a remote firewall, open the console. For the nftables example below, you can also arrange an automatic rollback:

~~~bash
sudo systemd-run --unit=lnx-firewall-rollback --on-active=5min /usr/sbin/nft delete table inet host_filter
~~~

Check the path to nft with `command -v nft`. This rollback removes the new table entirely, so use it only when installing the table for the first time. If the new SSH connection works, cancel the timer with `sudo systemctl stop lnx-firewall-rollback.timer`.

## nftables

Read [examples/nftables/host-filter.nft](../examples/nftables/host-filter.nft). It creates one `inet` table, which filters both IPv4 and IPv6. It replaces only its own table and leaves other tables alone.

~~~bash
sudo sh -c 'umask 077; nft list ruleset > /root/nft-before.txt'
sudo nft -c -f examples/nftables/host-filter.nft
sudo nft -f examples/nftables/host-filter.nft
sudo nft list table inet host_filter
~~~

The loopback interface, established connections, and necessary ICMP traffic are allowed. IPv6 neighbor discovery must remain allowed or IPv6 stops working. Do not drop all ICMPv6.

To undo the example:

~~~bash
sudo nft delete table inet host_filter
~~~

To persist the rules, install the file at `/etc/nftables-host-filter.nft` and include it from `/etc/nftables.conf`:

~~~text
include "/etc/nftables-host-filter.nft"
~~~

Read the distribution's `/etc/nftables.conf` first. The Debian and Ubuntu default starts with `flush ruleset`, which removes every existing table when nftables.service starts. That can remove rules created by Docker or another program. Then enable the service:

~~~bash
sudo nft -c -f /etc/nftables.conf
sudo systemctl enable nftables
~~~

If the host uses DHCP, uncomment the DHCP lines in the example and test a lease renewal.

## ufw

~~~bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw default deny routed
sudo ufw allow from 192.0.2.0/24 to any port 22 proto tcp
sudo ufw allow from 2001:db8:10::/64 to any port 22 proto tcp
sudo ufw allow 443/tcp
sudo ufw --dry-run enable
sudo ufw enable
sudo ufw status verbose
~~~

Allow SSH before enabling ufw. Check that `IPV6=yes` is set in `/etc/default/ufw`. Remove SSH rules that allow any source if you intend to restrict management access. `ufw status numbered` shows rule numbers for deletion.

## firewalld

firewalld can use runtime changes first. If the test fails, reload to discard runtime changes that were not saved as permanent.

~~~bash
sudo firewall-cmd --get-active-zones
sudo firewall-cmd --zone=public --list-all
sudo firewall-cmd --zone=public --add-rich-rule='rule family="ipv4" source address="192.0.2.0/24" port port="22" protocol="tcp" accept'
sudo firewall-cmd --zone=public --add-rich-rule='rule family="ipv6" source address="2001:db8:10::/64" port port="22" protocol="tcp" accept'
sudo firewall-cmd --zone=public --remove-service=ssh
sudo firewall-cmd --zone=public --add-service=https
~~~

Test a new SSH connection. If it works, save the runtime configuration:

~~~bash
sudo firewall-cmd --runtime-to-permanent
sudo systemctl enable firewalld
sudo firewall-cmd --permanent --zone=public --list-all
~~~

`--runtime-to-permanent` saves all runtime changes, including unrelated ones. Check the zone for other allowed services such as `cockpit` or `dhcpv6-client` and keep only those you need. If the interface is in a different zone, apply the commands to that zone.

## Check after applying

From an administrative workstation, open a new SSH session. Confirm that the application responds to its intended clients. Review dropped packets:

~~~bash
sudo journalctl -k --since "-10 min" --no-pager | grep 'host-filter drop'
~~~

On Docker hosts, published container ports are handled by Docker's own forwarding rules and may be reachable even when ufw denies them. Publish internal services as `127.0.0.1:8080:8080`.

## Service accounts and scheduled jobs

Use a dedicated user for each custom daemon. A systemd drop-in can reduce what the daemon can change:

~~~ini
[Service]
User=myapp
Group=myapp
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/myapp
~~~

Create the user and directories first, then run `sudo systemctl daemon-reload` and restart the service. Create `/etc/cron.allow` and add only users who need cron. If nobody uses at, disable `atd`.
