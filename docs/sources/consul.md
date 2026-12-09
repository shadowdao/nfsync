# `consul` source: Consul KV

The agent reads the published files as keys in Consul's key/value store, through the KV HTTP API.
Access is controlled with Consul ACL tokens. With the `watch` trigger, agents hold a blocking query on
the manifest key and apply a new config within about a second of it being published, instead of
waiting for the next pull.

## Layout

The files are KV keys under a key prefix, laid out like the other sources:

```
<prefix>config.json                   the manifest
<prefix>config.json.sig               its detached ed25519 signature
<prefix>lists/<name>.<sha256>.txt     IP lists, named by content hash
```

The URL names the Consul agent and the prefix:

| URL | Transport | Default port |
|---|---|---|
| `consul://host[:port]/key/prefix/` | HTTP | `8500` |
| `consul+https://host[:port]/key/prefix/` | HTTPS | `8501` |

`consul://127.0.0.1:8500/nfsync/prod/` reads the key `nfsync/prod/config.json`. The prefix must not
contain empty, `.` or `..` segments; the URL must not contain credentials, a query or a fragment.

## Configuration

Agents pointed at the local Consul client agent, with the `watch` trigger:

```json
{
  "environment": "prod",
  "source": {
    "url": "consul://127.0.0.1:8500/nfsync/prod/",
    "consul": { "token_file": "/etc/nfsync/consul-token" }
  },
  "trigger": { "type": "watch" },
  "signing": { "public_keys": [ { "key_id": "prod-2026", "public_key": "BASE64..." } ] }
}
```

| Setting | Env var | Flag | Default | Notes |
|---|---|---|---|---|
| `source.type` | `NFSYNC_SOURCE_TYPE` | `--source-type` | inferred | `consul`, inferred from a `consul://` or `consul+https://` URL. |
| `source.url` | `NFSYNC_SOURCE_URL` | `--source-url` | required | See [Layout](#layout). |
| `source.manifest` | `NFSYNC_SOURCE_MANIFEST` | `--source-manifest` | `config.json` | Manifest key under the prefix. |
| `source.timeout` | `NFSYNC_SOURCE_TIMEOUT` | `--source-timeout` | `30s` | For each fetch. Blocking queries of the `watch` trigger use their own, longer wait. |
| `source.consul.token_file` | `NFSYNC_SOURCE_CONSUL_TOKEN_FILE` | `--source-consul-token-file` | see [ACL token](#acl-token) | File holding the ACL token. |
| `source.consul.ca_file` | `NFSYNC_SOURCE_CONSUL_CA_FILE` | `--source-consul-ca-file` | `CONSUL_CACERT`, else system roots | PEM CA bundle for the Consul server certificate. Only valid with `consul+https://`. |
| `source.consul.datacenter` | `NFSYNC_SOURCE_CONSUL_DATACENTER` | `--source-consul-datacenter` | the Consul agent's | Sent as `?dc=`. |

`source.consul` is only valid for `consul` sources, and the s3 settings (`region`, `endpoint`,
`path_style`, `profile`) are not valid for them.

## ACL token

The token is never written in `agent.json`. The agent uses the first of:

1. the file `source.consul.token_file`;
2. the file named by `CONSUL_HTTP_TOKEN_FILE`;
3. the token in `CONSUL_HTTP_TOKEN`.

With none of them, requests are anonymous (fine only if the anonymous token may read the prefix).
A token file is re-read on every request, so it can be rotated in place by Vault Agent,
consul-template or similar, without restarting nfsync. An empty or unreadable token file is an
error, not an anonymous request.

The token travels in the `X-Consul-Token` header. With `consul://` (plain HTTP) it is sent in clear
text, which is fine for a local Consul agent (`consul://127.0.0.1:8500/...`); for a remote server use
`consul+https://`. nfsync never follows HTTP redirects from Consul, so the token is never sent to
another host (D23).

The CA bundle for `consul+https://` is `source.consul.ca_file`, else `CONSUL_CACERT`, else the system
roots.

The standard `CONSUL_*` variables are read by the source itself, not through the `NFSYNC_*` config
layers, so a systemd drop-in that sets them is enough:

```ini
# /etc/systemd/system/nfsync.service.d/consul.conf
[Service]
Environment=CONSUL_HTTP_TOKEN_FILE=/etc/nfsync/consul-token
# Environment=CONSUL_CACERT=/etc/consul.d/ca.pem    (with a consul+https:// URL)
```

Keep the token file `root` `0600`. It must be owned by root (or readable through its group): the
agent runs as root but with only `CAP_NET_ADMIN`, so it can't read a `0600` file owned by another
user, such as the user Vault Agent or consul-template runs as.

### ACL policies

Agents only read:

```hcl
# nfsync-agent-prod.hcl
key_prefix "nfsync/prod/" {
  policy = "read"
}
```

The CI job that publishes writes (write includes read, which `nfsync publish` needs to skip unchanged
values):

```hcl
# nfsync-publish-prod.hcl
key_prefix "nfsync/prod/" {
  policy = "write"
}
```

```sh
consul acl policy create -name nfsync-agent-prod   -rules @nfsync-agent-prod.hcl
consul acl policy create -name nfsync-publish-prod -rules @nfsync-publish-prod.hcl
consul acl token create -description "nfsync agents (prod)" -policy-name nfsync-agent-prod
consul acl token create -description "nfsync CI publish (prod)" -policy-name nfsync-publish-prod
```

Put the agent token's `SecretID` in the token file on each host. Keep the publish token in CI only.

## Change detection

The ETag of a key is its `ModifyIndex` (the `X-Consul-Index` header of the single-key read). While
`config.json` keeps the same index, the pass ends there and nothing is re-applied. Consul has no
`If-None-Match`, so the value is still transferred on every read; manifests are small, and lists are
only fetched when their sha256 isn't in the local cache.

| Consul response | Agent behaviour |
|---|---|
| `200`, same index | Unchanged. |
| `200`, new index | Fetch the signature, verify, apply. |
| `404` | Not found (error in `/status`, enforcement unchanged). |
| `403` | Token or policy problem. |
| `5xx` (for example `No cluster leader`) | Retried once with `?stale`, so any server can answer while the cluster has no leader. Stale data is safe: the manifest is signed and carries its own expiry and version. Reads use default consistency whenever the leader answers. |

## Watch trigger

```json
"trigger": { "type": "watch", "interval": "5m" }
```

`trigger.type: "watch"` is only valid with a `consul` source. Any other source type is a config
validation error rather than a silent fallback to `pull`, so `watch` always means "changes arrive in
seconds".

- The agent holds a [blocking query](https://developer.hashicorp.com/consul/api-docs/features/blocking)
  on the manifest key: `GET /v1/kv/<prefix>config.json?index=N&wait=...`. When the key's index
  changes, it reconciles, so a publish is applied within about a second.
- `trigger.interval` (default `5m` for `watch`) is the longest time between two full reconciles. A
  reconcile runs at least that often whatever the source does, so staleness (`max_staleness`),
  manifest expiry and re-enforcement are checked even if Consul is down or the key never changes.
  The blocking query's `wait` is derived from it: slightly less than the time left before the next
  periodic reconcile (allowing for Consul's `wait/16` jitter), at most `10m`, Consul's cap.
- `trigger.jitter_percent` is not used by `watch`.
- A blocking query that returns with no change counts as source contact for staleness
  (`source_last_success`) only if the index is that of the manifest the agent applied. A rejected
  manifest sitting unchanged in Consul (bad signature, lower version, ...) does not keep the agent
  "fresh".
- A failed query is retried after a backoff of 1s, doubling up to 60s, with ±20% jitter. The backoff
  never delays the periodic reconcile. Failures are logged as `watch: blocking query failed; retrying`.
- An index lower than the last one (for example after a snapshot restore) is treated as a reset: the
  agent reconciles and blocks on the new index. An index of `0` is treated as `1`. Spurious wake-ups
  are rate-limited: at most one query that returns no change, and one reconcile caused by a change,
  per second.
- A missing manifest key is not a watch error; the query wakes when the key is created.

The signature is verified on every change, exactly as with `pull`: watching does not weaken trust.

**Fleet load.** Every agent keeps one long-lived HTTP connection to its Consul agent. Point agents at
the local Consul client agent (`consul://127.0.0.1:8500/...`), which forwards to the servers, rather
than at the servers directly.

## Size limits

Consul limits a KV value to 512 KiB by default (`kv_max_value_size` on the servers). Lists larger than
that cannot live in Consul. Publish them to `http(s)://` or `s3://` and reference them with a
per-list `source` override, in the project file:

```json
"lists": {
  "office-vpn": { "file": "lists/office-vpn.txt" },
  "spamhaus":   { "file": "feeds/spamhaus-drop.txt", "source": "s3://shared-feeds/nfsync/" }
}
```

which `nfsync build` copies into the manifest:

```json
"spamhaus": {
  "ref": "lists/spamhaus.3f2a...e1.txt",
  "sha256": "3f2a...e1",
  "source": "s3://shared-feeds/nfsync/"
}
```

The manifest and the small lists stay in Consul; the large list is fetched from S3 and still verified
against the signed sha256. Per-list overrides cannot be `consul://` URLs. An `s3://` override does not
inherit any s3 settings from a `consul` main source, so its region and credentials come from the AWS
SDK defaults (`AWS_REGION`, instance role, ...). See [per-list sources](README.md#per-list-sources).

Publishing a value over the limit fails with HTTP `413` and an error that names this fix. The
signature and manifest are written in one transaction, which Consul also caps (`txn_max_req_len`,
512 KiB by default, values base64-encoded); a manifest and its signature are far below that.

## Publishing

```sh
nfsync publish release/ --dest consul://consul.service:8500/nfsync/prod/ \
    --consul-token-file /run/secrets/consul-ci-token --agent-config agent.json
```

The token can also come from `CONSUL_HTTP_TOKEN_FILE` or `CONSUL_HTTP_TOKEN`; `--consul-ca-file` and
`--consul-datacenter` mean the same as the agent's settings. `nfsync publish`:

1. verifies the release;
2. writes each list with `PUT /v1/kv/<key>`;
3. writes `config.json.sig` and `config.json` together in one Consul transaction (`PUT /v1/txn`), so
   agents never see a manifest without its signature.

The manifest operation is a check-and-set against the `ModifyIndex` publish read, so a manifest
written by a concurrent publisher in between is never silently overwritten: publish fails with
`the manifest changed since this publish read it (another publisher?); nothing was overwritten,
re-run publish`. Values that already hold the same bytes are skipped. Lists with a per-list `source`
are uploaded to that location (or skipped with `--skip-override-lists`).

`nfsync diff` and `nfsync build --previous` accept `consul://` locations too, with the same
`--consul-*` flags. See [publishing.md](../publishing.md#nfsync-publish).

`publish` never deletes keys. Prune old `lists/` keys separately, keeping those the manifests you
still serve refer to.

## Troubleshooting

```sh
# As the agent would, with the same token:
CONSUL_HTTP_TOKEN_FILE=/etc/nfsync/consul-token consul kv get -detailed nfsync/prod/config.json
nfsync status | jq '.last_error, .source_last_success, .stale_seconds'
journalctl -u nfsync | grep 'watch:'
```

| Symptom | Meaning |
|---|---|
| `permission denied (HTTP 403 ...)` | No token found, or its policy lacks `read` (agents) / `write` (publish) on the prefix. |
| `value too large (HTTP 413 ...)` | A list is over `kv_max_value_size`; move it to a per-list `source` (see [Size limits](#size-limits)). |
| `HTTP 500: No path to datacenter` | `source.consul.datacenter` names a datacenter this Consul agent cannot reach (typo, or not federated). |
| `x509: certificate signed by unknown authority` | Set `source.consul.ca_file` or `CONSUL_CACERT` to the Consul CA. `ca_file` requires a `consul+https://` URL. |
| `http: server gave HTTP response to HTTPS client` / TLS handshake errors | Scheme and port don't match: `consul://` is HTTP (8500), `consul+https://` is HTTPS (8501). |
| `consul token file ...` | The token file is missing, unreadable or empty. |
| Watch never wakes on publish | The agent watches `<prefix><source.manifest>`: check that `source.url`'s prefix and `source.manifest` match where publish writes. Look for `watch: blocking query failed` in the logs. |
| `stale_seconds` grows while the watch reports no change | The manifest in Consul was rejected (see `last_error`); unchanged rejected manifests do not count as source contact. |
| `signature: ...` | Manifest and signature from different publishes, or an untrusted key. |
