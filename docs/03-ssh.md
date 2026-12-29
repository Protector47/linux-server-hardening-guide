# SSH server

Covers LNX-09 through LNX-16. The example configuration is [00-hardening.conf](../examples/rootfs/etc/ssh/sshd_config.d/00-hardening.conf).

## Precedence

For most sshd settings, the first value obtained is used. A Match block that applies to the connection overrides the global settings for that connection.

Current Debian, Ubuntu, and RHEL family systems usually start `/etc/ssh/sshd_config` with:

~~~text
Include /etc/ssh/sshd_config.d/*.conf
~~~

Check that the line exists and appears before other settings. Cloud images may ship `/etc/ssh/sshd_config.d/50-cloud-init.conf` or another file that enables passwords. The example is named `00-hardening.conf` so it is read first. Still read the other drop-ins and remove settings that contradict the baseline, because they make later reviews confusing.

~~~bash
sudo grep -HnEi '^[[:space:]]*(Include|Match|PermitRootLogin|PasswordAuthentication|KbdInteractiveAuthentication|AllowUsers|AllowGroups)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*
~~~

## Apply the change

**Step 1.** Confirm that each administrator is in `linux-admins` and has a working public key in `~/.ssh/authorized_keys`.

**Step 2.** Open a second SSH session with that account and run `sudo -v`. Leave both sessions open.

**Step 3.** Install the drop-in:

~~~bash
sudo install -m 0644 -o root -g root examples/rootfs/etc/ssh/sshd_config.d/00-hardening.conf /etc/ssh/sshd_config.d/00-hardening.conf
sudo /usr/sbin/sshd -t
sudo /usr/sbin/sshd -T -C user=alice,host=admin.example.com,addr=192.0.2.10
~~~

**Step 4.** If the effective settings are correct, reload the daemon:

~~~bash
# Debian and Ubuntu
sudo systemctl reload ssh

# RHEL, AlmaLinux, Rocky Linux
sudo systemctl reload sshd
~~~

**Step 5.** Open a new session as the administrator. Then confirm that a root login attempt is refused, testing only your own server.

Ubuntu 22.10 and later may use socket activation for SSH. A reload still applies authentication settings, but if you change the listening port on a socket-activated host, change the socket unit as well. This guide keeps port 22 and restricts access with the firewall.

## Match blocks

Match blocks continue until the next Match line or the end of the file. Put them after global settings.

If the server is a jump host, do not enable forwarding globally. Remove `DisableForwarding yes` from the global configuration, keep forwarding disabled by default, and allow only the forwarding that the jump group needs:

~~~text
Match Group jump-users
    AllowTcpForwarding local
    PermitOpen 192.0.2.20:22 192.0.2.21:22
    AllowAgentForwarding no
~~~

Add the jump group to `AllowGroups` if its members need to connect. Check the result with `sshd -T -C` for a user in that group and for a user outside it.

## Authentication

The example disables both password and keyboard-interactive authentication. Disabling only PasswordAuthentication can leave password prompts available through keyboard-interactive PAM authentication.

Keep `UsePAM yes`. It still checks account expiry and session limits.

If you need multi-factor authentication, configure the PAM module and test it before changing the baseline. One option is to require a public key followed by keyboard-interactive authentication with `AuthenticationMethods publickey,keyboard-interactive`, and enable `KbdInteractiveAuthentication yes` for that method. Record this deviation from the example and verify that keyboard-interactive authentication cannot fall back to a password alone.

Restrict automation keys in `authorized_keys` where possible:

~~~text
from="192.0.2.15",restrict,command="/usr/local/bin/backup-export" ssh-ed25519 AAAA... backup@example.com
~~~

The key above is a placeholder. `restrict` disables forwarding and terminal allocation for that key.

## Algorithms

The example lists algorithms supported by the OpenSSH versions in the releases named in the [rollout guide](01-rollout.md). An unknown algorithm name prevents sshd from starting, which is why `sshd -t` is required.

Newer OpenSSH releases offer post-quantum hybrid key exchange. Add those algorithms to the beginning of `KexAlgorithms` if `ssh -Q kex` lists them on both the server and your clients.

On RHEL, AlmaLinux, and Rocky Linux, check the system-wide policy with `update-crypto-policies --show`. On FIPS hosts, remove the three algorithm lines from the drop-in and use the system policy. Show the effective values with `sshd -T`.

## Rollback

If the new login fails, use the session you left open or the console. Remove or restore the drop-in, run `sshd -t`, and reload SSH. Read the logs with:

~~~bash
sudo journalctl -u ssh -u sshd --since "-15 min" --no-pager
~~~
