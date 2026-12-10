#!/bin/bash
# Image hygiene, last step of the build (runs as root). Removes build inputs,
# caches, logs, keys and per-instance state so every instance launched from
# the AMI starts like a fresh one.
set -euo pipefail
set -x

rm -rf /tmp/nfsync-build

# Nothing nfsync-specific may carry over (/run is a tmpfs anyway).
rm -rf /var/lib/nfsync /etc/nfsync/agent.json /etc/systemd/system/nfsync-proxy.service.d/30-memory.conf

dnf clean all
rm -rf /var/cache/dnf/*

# SSH: host keys are regenerated on first boot; Packer's temporary key is
# removed by ssh_clear_authorized_keys, this covers anything else.
rm -f /etc/ssh/ssh_host_*
rm -f /root/.ssh/authorized_keys
find /home -maxdepth 3 -path '*/.ssh/authorized_keys' -delete

# cloud-init: forget this instance (seed, instance data, logs, machine-id)
# so the next boot runs user data again.
cloud-init clean --logs --seed
# An empty machine-id makes systemd generate a new one on first boot.
truncate -s 0 /etc/machine-id
rm -f /var/lib/dbus/machine-id
# The build instance's hostname would otherwise name every new instance
# until cloud-init sets its own.
truncate -s 0 /etc/hostname

# Logs and history.
journalctl --rotate || true
journalctl --vacuum-time=1s || true
rm -rf /var/log/journal/*
find /var/log -type f \( -name '*.gz' -o -name '*.[0-9]' -o -name '*-[0-9]*' \) -delete
find /var/log -type f -exec truncate -s 0 {} +
rm -f /root/.bash_history /home/*/.bash_history
rm -rf /tmp/* /var/tmp/*

sync
