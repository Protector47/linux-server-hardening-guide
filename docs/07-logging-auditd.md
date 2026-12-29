# Logging, auditd, and time synchronization

Covers LNX-39 through LNX-45.

## Time synchronization

Set the clock before relying on logs. Use chrony on either distribution family.

~~~bash
# Debian and Ubuntu
sudo apt install chrony
# configuration: /etc/chrony/chrony.conf

# RHEL, AlmaLinux, Rocky Linux
sudo dnf install chrony
# configuration: /etc/chrony.conf
~~~

Set the approved servers, for example:

~~~text
server time1.example.com iburst nts
server time2.example.com iburst nts
~~~

Remove `nts` if the server does not support Network Time Security. Enable the service and check synchronization:

~~~bash
# Debian and Ubuntu use chrony; RHEL family uses chronyd
sudo systemctl enable --now chrony
sudo timedatectl set-timezone UTC
chronyc tracking
chronyc -n sources
timedatectl show
~~~

If systemd-timesyncd is active, check that installing chrony disabled it. `chronyc -n authdata` shows whether NTS authentication is in use.

## journald

Install [90-hardening.conf](../examples/rootfs/etc/systemd/journald.conf.d/90-hardening.conf):

~~~bash
sudo install -d -m 0755 /etc/systemd/journald.conf.d
sudo install -m 0644 examples/rootfs/etc/systemd/journald.conf.d/90-hardening.conf /etc/systemd/journald.conf.d/90-hardening.conf
sudo systemctl restart systemd-journald
sudo journalctl --disk-usage
sudo journalctl --verify
~~~

Adjust the size limits to the disk. `Seal=yes` marks journal data for forward-secure sealing, but sealing only works after you generate a sealing key with `journalctl --setup-keys`. Store the verification key off the host.

Journal sealing and local permissions do not protect logs from an administrator who can rewrite the whole disk. Forward logs elsewhere.

## Forwarding

Use the agent your organization already operates. A minimal rsyslog example, with the certificate and key paths changed to match your collector:

~~~text
module(load="imuxsock")
module(load="imjournal" StateFile="imjournal.state")

action(
  type="omfwd"
  target="logs.example.com"
  port="6514"
  protocol="tcp"
  StreamDriver="gtls"
  StreamDriverMode="1"
  StreamDriverAuthMode="x509/name"
  StreamDriverPermittedPeer="logs.example.com"
  queue.type="LinkedList"
  queue.filename="remote"
  queue.saveOnShutdown="on"
)
~~~

TLS forwarding needs the rsyslog GnuTLS module, packaged as `rsyslog-gnutls`. Check the existing rsyslog configuration before adding input modules, so messages are not read twice. Validate with `sudo rsyslogd -N1`.

Forward audit logs separately through the audit dispatcher or the same log agent if they are not already in the journal. Alert when a server stops sending logs.

## auditd

~~~bash
# Debian and Ubuntu
sudo apt install auditd audispd-plugins

# RHEL, AlmaLinux, Rocky Linux
sudo dnf install audit audit-libs
~~~

Read [60-hardening.rules](../examples/rootfs/etc/audit/rules.d/60-hardening.rules). Remove watches for paths that do not exist on the host. On minimal systems, `/etc/adjtime`, `/etc/crontab`, or `/etc/ssh/sshd_config.d/` may be absent.

~~~bash
sudo install -m 0640 examples/rootfs/etc/audit/rules.d/60-hardening.rules /etc/audit/rules.d/60-hardening.rules
sudo systemctl enable --now auditd
sudo augenrules --load
sudo auditctl -l
sudo auditctl -s
~~~

`augenrules --load` combines all `*.rules` files in `/etc/audit/rules.d/` in lexical order. The example does not start with `-D`, because that would remove rules loaded from earlier files. If the distribution's first rules file contains `-D`, it clears old rules before loading the set.

If you need auditing to start early in the boot process, add `audit=1` to the kernel command line using the distribution's GRUB configuration.

## Additional syscall rules

The file watches in the example are portable. To also audit changes made through time and module system calls on x86_64, add rules for both ABIs:

~~~text
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -F auid>=1000 -F auid!=-1 -k time-change
-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -F auid>=1000 -F auid!=-1 -k time-change
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules
-a always,exit -F arch=b32 -S init_module,finit_module,delete_module -k modules
~~~

On AArch64, use `arch=b64` only. The `auid` filter limits time-change events to logged-in users; time daemons can otherwise generate many events. Drop that filter if you need to record every time change.

Some audit versions require `auid!=unset` or `auid!=4294967295`. Check the auditctl manual page if a rule fails to load.

## Searching events

~~~bash
sudo ausearch -k identity -ts today -i
sudo ausearch -k sudoers -ts recent -i
sudo aureport --key --summary
~~~

`-i` converts numeric IDs to names. Omit it when saving output for another tool.

## Storage and locking

Review `/etc/audit/auditd.conf`:

~~~text
log_file = /var/log/audit/audit.log
max_log_file = 50
num_logs = 10
max_log_file_action = ROTATE
space_left_action = SYSLOG
admin_space_left_action = SYSLOG
disk_full_action = SUSPEND
disk_error_action = SUSPEND
~~~

Choose disk failure actions according to the service. Suspending audit loses events; halting the system stops the service. In either case, send the underlying alerts to monitoring.

Restart auditd to apply changes to auditd.conf. On systemd, use `sudo service auditd restart` or send the signal described in the auditd manual, because some distributions restrict direct systemctl stop operations for auditd.

Appending `-e 2` to the last rules file makes audit rules immutable until the next reboot. Add it only after the rules are stable and the operators know that every audit change will require a reboot.
