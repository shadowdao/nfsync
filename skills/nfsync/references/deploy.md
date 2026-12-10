# Deploying agents and rolling out

## Contents

- [Rollout order](#rollout-order)
- [Install on a host (filter mode)](#install-on-a-host-filter-mode)
- [Proxy hosts](#proxy-hosts)
- [Kubernetes nodes](#kubernetes-nodes)
- [Verify a host](#verify-a-host)
- [Commands that change a live host](#commands-that-change-a-live-host)
- [Upgrades and removal](#upgrades-and-removal)

## Rollout order

1. **Publish first.** A signed, unexpired manifest for the environment must already be at the source:
   a host that has never fetched one stays in the **baseline** (drop all inbound except the safe
   list; `/healthz` 503).
2. **Safe list checked.** `nfsync render --baseline --config agent.json`; confirm management access,
   LB health checks, cluster peers, scrapers are in it.
3. **Staging environment**, then a **prod canary** (one or two hosts / a labelled node pool / one ASG
   instance), then the rest in batches.
4. On the canary: `nfsync status`, service health from outside, the rollback self-check (publish a
   deliberately bad list-only change in staging and watch it roll back when `rollback.on_list_changes`
   is on).
5. Afterwards, manifest changes need no deployment: every agent pulls within `trigger.interval` (or
   ~1 s with Consul `watch`). Agent config (`agent.json`) and binary changes always go canary first.

`publish` itself handles object order (lists → signature → manifest); no manual sequencing needed.

## Install on a host (filter mode)

Supported: Ubuntu 20.04+, Debian 11+, Amazon Linux 2023+, AlmaLinux/Rocky 8+, amd64/arm64, kernel
≥ 4.18. Verify the release (key `docs/release-signing-key.asc`, fingerprint
`997F 4330 460F BB04 B967  FF0E 5F40 5008 8E14 57E9`):

```sh
v=0.3.0 arch=amd64                                       # or arm64
base=https://github.com/shadowdao/nfsync/releases/download/v$v
curl -fLO "$base/nfsync_${v}_linux_${arch}.zip"
curl -fLO "$base/nfsync_${v}_SHA256SUMS"
curl -fLO "$base/nfsync_${v}_SHA256SUMS.sig"
gpg --import release-signing-key.asc                     # once
gpg --verify "nfsync_${v}_SHA256SUMS.sig" "nfsync_${v}_SHA256SUMS"
sha256sum --ignore-missing -c "nfsync_${v}_SHA256SUMS"
unzip "nfsync_${v}_linux_${arch}.zip" nfsync && install -m 0755 nfsync /usr/bin/nfsync
nfsync version
```

Config and units (from a checkout of the repo's `packaging/`):

```sh
install -d -m 0700 /etc/nfsync
install -m 0600 agent.json /etc/nfsync/agent.json
install -m 0644 packaging/systemd/nfsync.service packaging/systemd/nfsync-baseline.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now nfsync-baseline.service nfsync.service      # changes the firewall: confirm first
```

- `nfsync-baseline.service` restores last-known-good (or the baseline) early in boot; it is skipped
  while `/etc/nfsync/agent.json` doesn't exist. `nfsync.service` restarts every 5 s while the config
  is missing or invalid.
- Config written by user data/cloud-init: follow it with `systemctl start nfsync-baseline.service
  nfsync.service`. Better: put `agent.json` in the image.
- Images: `nfsync seed-state --config /etc/nfsync/agent.json` at image build bakes the current
  manifest as last-known-good without touching nftables (new instances then boot into a policy even
  during a source outage; rebuild images regularly).
- Mask `nftables.service` (or make it flush only its own tables); check conntrack sizing.

## Proxy hosts

AWS: the AMI (`packaging/packer`, `packer build -var nfsync_version=0.3.0 packaging/packer`) +
Terraform module (`deploy/terraform/modules/nfsync-proxy`). The AMI starts nothing until
`agent.json` exists; the module's user data runs `nfsync-configure --stdin` (or
`--ssm-parameter`), which writes the config and starts the units. See
[proxy-mode.md](proxy-mode.md#aws-nlb).

Elsewhere, in addition to the filter-mode install:

```sh
install -D -m 0644 packaging/sysusers.d/nfsync-proxy.conf /usr/lib/sysusers.d/nfsync-proxy.conf
systemd-sysusers /usr/lib/sysusers.d/nfsync-proxy.conf
install -m 0644 packaging/systemd/nfsync-proxy.service /etc/systemd/system/
install -D -m 0644 packaging/systemd/nfsync.service.d/proxy.conf /etc/systemd/system/nfsync.service.d/proxy.conf
mkdir -p /etc/systemd/system/nfsync-proxy.service.d
printf '[Service]\nEnvironment=NFSYNC_PROXY_LISTEN=0.0.0.0:9181\n' > /etc/systemd/system/nfsync-proxy.service.d/listen.conf
systemctl daemon-reload
systemctl enable --now nfsync-baseline.service nfsync.service nfsync-proxy.service   # confirm first
```

Agent config: `mode: "proxy"`, safe-list entry for the LB health checks on 9181
(`templates/agent/agent-proxy.json`).

## Kubernetes nodes

Image `ghcr.io/shadowdao/nfsync:<version>` (distroless, pin the digest), manifests in
`deploy/kubernetes/` (DaemonSet: hostNetwork, `NET_ADMIN` only, state in hostPath
`/var/lib/nfsync`, exec probes `nfsync healthcheck` / `--live`, `system-node-critical`). Use a
kustomize overlay that replaces the `nfsync-agent` ConfigMap with your `agent.json` and pins the
image; canary with a `nodeSelector` (`nfsync=canary`), then remove it (rolls one node at a time).

agent.json for nodes: `default_inbound: "accept"` and a safe list with `nodes` (node subnets, all
ports), `pods` (pod CIDRs), `admin-api` (22, 6443 from admins), `lb-health` (NodePort range, 10256),
`monitoring`. Prefer a config source outside the cluster.

<!-- nfsync-check: agent -->
```json
{
  "environment": "prod",
  "source": { "url": "https://config.example.com/nfsync/prod/" },
  "trigger": { "type": "pull", "interval": "60s", "jitter_percent": 20 },
  "signing": { "public_keys": [ { "key_id": "prod-2026", "public_key": "<printed by nfsync keygen>" } ] },
  "default_inbound": "accept",
  "safe_list": [
    { "name": "nodes", "sources": ["10.0.0.0/16"] },
    { "name": "pods", "sources": ["10.244.0.0/16"] },
    { "name": "admin-api", "proto": "tcp", "ports": [22, 6443], "sources": ["192.0.2.0/24"] },
    { "name": "lb-health", "proto": "tcp", "ports": ["30000-32767", 10256], "sources": ["198.51.100.0/24"] }
  ]
}
```

```sh
kubectl apply -k my-cluster/
kubectl -n nfsync rollout status ds/nfsync
kubectl -n nfsync exec ds/nfsync -- nfsync status
```

Removal: delete the DaemonSet first, then run `deploy/kubernetes/cleanup/` (runs `nfsync
delete-table` and empties the state dir on every node); deleting the DaemonSet alone leaves the
last rules enforced by design.

## Verify a host

```sh
nfsync version
systemctl status nfsync nfsync-baseline
nfsync status | jq '{config_version, enforcement, stale_seconds, last_error, source_last_success}'
nfsync healthcheck && echo enforced
journalctl -u nfsync -n 50 | grep -E 'capabilities|config_applied|reconcile_failed'
curl -s 127.0.0.1:9180/metrics | grep -E '^nfsync_(configured|config_version|stale_seconds)'
nft list table inet nfsync | head -40          # if nft is installed (read-only)
```

Proxy mode also: `systemctl status nfsync-proxy`, `curl -s 127.0.0.1:9181/healthz`,
`nfsync status | jq .proxy`.

## Commands that change a live host

Ask for explicit confirmation before running any of these on a real host (or before telling an
automated tool to): `systemctl enable --now|start|restart|stop nfsync*`, `nfsync run` (including
`--once`), `nfsync apply-baseline`, `nfsync delete-table`, `systemctl reload|restart nfsync-proxy`,
`nfsync proxy server drain|ready`, `nft` writes, `systemctl mask nftables`, editing
`/etc/nfsync/agent.json` (takes effect on restart). Read-only and safe: `status`, `healthcheck`,
`render`, `validate`, `diff`, `version`, `nft list`, `journalctl`.

## Upgrades and removal

- Agent: replace `/usr/bin/nfsync`, `systemctl restart nfsync` (kernel rules stay; proxied
  connections unaffected). Read the changelog first: before 1.0 a minor release may change formats.
- Proxy: `systemctl reload nfsync-proxy` (zero downtime; old process drains up to 1 h).
- Uninstall a host: `systemctl disable --now nfsync nfsync-baseline` then `nfsync delete-table`
  (only deletes a table with nfsync's marker chain; `--force` skips that check) and
  `rm -rf /var/lib/nfsync`.
