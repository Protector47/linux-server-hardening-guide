#!/usr/bin/env bash
# Stage or install the drop-in baseline. Dry run unless --apply is given.
#
#   ./examples/install-baseline.sh                  show planned changes for /
#   ./examples/install-baseline.sh --dest /tmp/x    plan changes for a staging directory
#   sudo ./examples/install-baseline.sh --apply     install on this server
#
# The script never reloads or restarts services, never changes the firewall,
# and refuses to overwrite an existing file whose content differs.

set -euo pipefail

usage() {
    sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
}

dest="/"
apply=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --apply) apply=1 ;;
        --dry-run) apply=0 ;;
        --dest)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "error: --dest needs a directory" >&2
                exit 2
            fi
            dest="$2"
            shift
            ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

case "$dest" in
    /*) ;;
    *) echo "error: --dest must be an absolute path" >&2; exit 2 ;;
esac
if [ ! -d "$dest" ]; then
    echo "error: destination does not exist: $dest" >&2
    exit 2
fi
dest="$(cd "$dest" && pwd -P)"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
source_root="$here/rootfs"

# fstab and the main sshd and sudoers files need host-specific review.
files=(
    "etc/ssh/sshd_config.d/00-hardening.conf 0644"
    "etc/sysctl.d/90-hardening.conf 0644"
    "etc/systemd/journald.conf.d/90-hardening.conf 0644"
    "etc/audit/rules.d/60-hardening.rules 0640"
)

if [ "$dest" = "/" ]; then
    if [ "$apply" -eq 1 ] && [ "$(id -u)" -ne 0 ]; then
        echo "error: --apply on / requires root" >&2
        exit 2
    fi
    if ! getent group linux-admins >/dev/null; then
        echo "error: create the linux-admins group and test administrator access first" >&2
        exit 2
    fi
    if ! grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; then
        echo "error: /etc/ssh/sshd_config does not include /etc/ssh/sshd_config.d/*.conf" >&2
        exit 2
    fi
fi

# Check every destination before writing anything.
conflicts=0
for entry in "${files[@]}"; do
    read -r rel mode <<<"$entry"
    src="$source_root/$rel"
    target="$dest/$rel"
    if [ ! -f "$src" ]; then
        echo "error: missing source file: $src" >&2
        exit 2
    fi

    # Refuse symlinks in the destination path.
    current="$dest"
    [ "$current" = "/" ] && current=""
    IFS='/' read -r -a parts <<<"$rel"
    for part in "${parts[@]}"; do
        current="$current/$part"
        if [ -L "$current" ]; then
            echo "error: refusing symbolic link: $current" >&2
            exit 2
        fi
    done

    if [ -e "$target" ]; then
        if [ ! -f "$target" ] || ! cmp -s "$src" "$target"; then
            echo "conflict: $target already exists and differs; review it manually" >&2
            conflicts=1
        fi
    fi
done
if [ "$conflicts" -ne 0 ]; then
    echo "No files changed." >&2
    exit 1
fi

tmp=""
cleanup() {
    if [ -n "$tmp" ]; then
        rm -f "$tmp"
    fi
}
trap cleanup EXIT

for entry in "${files[@]}"; do
    read -r rel mode <<<"$entry"
    src="$source_root/$rel"
    target="$dest/$rel"
    [ "$dest" = "/" ] && target="/$rel"
    if [ -f "$target" ]; then
        echo "unchanged: $target"
        if [ "$apply" -eq 1 ]; then
            chmod "$mode" "$target"
            if [ "$dest" = "/" ]; then
                chown root:root "$target"
            fi
        fi
        continue
    fi
    if [ "$apply" -eq 0 ]; then
        echo "would install: $target ($mode)"
        continue
    fi
    install -d -m 0755 "$(dirname "$target")"
    tmp="$(mktemp "$(dirname "$target")/.lnx-baseline.XXXXXX")"
    install -m "$mode" "$src" "$tmp"
    if [ "$dest" = "/" ]; then
        chown root:root "$tmp"
    fi
    mv -f "$tmp" "$target"
    tmp=""
    echo "installed: $target"
done

if [ "$apply" -eq 0 ]; then
    echo "Dry run only. Use --apply to write files."
else
    echo "Files installed. Validate and reload services as described in docs/01-rollout.md."
fi
