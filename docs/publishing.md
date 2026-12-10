# Writing and publishing a config

A published config is three kinds of file, served by any [source](sources/README.md):

```
config.json                     the manifest: policies, list references, version, expiry
config.json.sig                 detached ed25519 signature over the exact bytes of config.json
lists/<name>.<sha256>.txt       IP lists, immutable, named by content hash
```

The usual way to produce them is a small git repository (a *project*) and three commands in CI:

```sh
nfsync build   project/ --out release/ --sign-key prod.pem   # normalize lists, write config.json + .sig
nfsync diff    s3://acme-nfsync/prod/ release/               # what changes, for review
nfsync publish release/ --dest s3://acme-nfsync/prod/        # lists, then signature, then manifest
```

[Building a release](#building-a-release) describes the project format and the commands. Sections 1
to 5 after it describe the published files themselves, and how to produce them by hand with
`nfsync hash`, `validate` and `sign` if you prefer your own tooling.

## Building a release

### The project

A project is a directory with `nfsync.project.json` and the list files:

```
project/
  nfsync.project.json
  lists/office-vpn.txt
  lists/partners.txt
  feeds/spamhaus-drop.txt       fetched and committed (or downloaded) by CI
```

```jsonc
{
  // Comments and trailing commas are allowed in the project file.
  "environment": "prod",
  "expires_in": "168h",
  "policies": [
    {
      "name": "public-web",
      "ports": { "tcp": [80, 443] },
      "mode": "deny_listed",
      "deny": ["spamhaus"],
      "max_staleness": "24h"
    },
    {
      "name": "admin",
      "ports": { "tcp": [8443] },
      "mode": "allow_listed",
      "allow": ["office-vpn", "partners"]
    }
  ],
  "lists": {
    "office-vpn": { "file": "lists/office-vpn.txt" },
    "partners":   { "file": "lists/partners.txt" },
    "spamhaus":   { "file": "feeds/spamhaus-drop.txt", "source": "s3://shared-feeds/nfsync/" }
  }
}
```

| Field | Required | Description |
|---|---|---|
| `environment` | yes | Copied into the manifest; must equal the agents' `environment`. |
| `expires_in` | no | Manifest lifetime from the build time, as a Go duration. Default `168h` (7 days). Rebuild and publish well before it runs out. |
| `policies` | yes | Exactly the manifest's [policies](#policies), copied unchanged. |
| `lists` | yes | List name → `file` (relative to the project directory) and an optional `source` (a [per-list source](sources/README.md#per-list-sources), copied into the manifest). |
| `proxy` | no | Exactly the manifest's [proxy stanza](#proxy-stanza), copied unchanged and validated (errors and warnings carry the project file and the `proxy.` path). |
| `$schema` | no | Ignored; for editors. |

Parsing is strict like the manifest's: unknown or duplicate keys and wrong types are errors with their
path, for example `project/nfsync.project.json: policies[1].modee: unknown field (did you mean "mode"?)`.

### `nfsync build`

```sh
nfsync build <project-dir> --out <release-dir> [flags]
```

It parses every list file strictly (a malformed line or an entry with host bits set is an error,
reported as `file:line`), normalizes it (duplicates removed, overlapping and adjacent prefixes merged,
IPv4 and IPv6 split and sorted), and writes the release directory:

```
release/
  config.json                              canonical JSON
  config.json.sig                          with --sign-key
  lists/<name>.<sha256>.txt                normalized list, one prefix per line
```

`config.json` is plain JSON with a fixed key order and two-space indentation, so building the same
inputs with the same `--version` and `--now` gives byte-identical output. It is checked with the same
validation as `nfsync validate` (policy modes, ports claimed twice, unknown lists, empty allow lists,
...); errors point at the project file. Building again into the same directory adds the new list files
and replaces the manifest; an unsigned build removes a stale `config.json.sig`.

| Flag | Default | Description |
|---|---|---|
| `--out DIR` | required | Release directory to write. |
| `--version N` | build time (Unix seconds) | Manifest `version`. Unix time keeps it increasing without state. |
| `--now RFC3339` | current time | Build time; `expires` = now + `expires_in`. |
| `--sign-key FILE` | none | Sign `config.json` (writes `config.json.sig`). The key file must not be readable by group or others. |
| `--agent-config FILE` | none | An agent config (`agent.json`): enables the safe-list overlap warning, warns when its `environment` differs, and warns when `--sign-key` isn't one of its `signing.public_keys`. |
| `--previous LOC` | none | The release currently published: a directory, `file://`, `https://`, `s3://` or `consul://` location. Enables the version and size-change checks. A location with no `config.json` yet is skipped with a note. |
| `--max-change-percent P` | `50` | Warn when a list's prefix count changes by more than P% versus `--previous` and by at least 10 entries. `0` disables. |
| `--strict=false` | strict | Mask entries with host bits set (with a warning) instead of rejecting them. |
| `--fail-on-warning` | off | Exit with an error, writing nothing, if there is any warning. |
| `--region`, `--endpoint`, `--path-style`, `--profile`, `--timeout` | | How to read an `s3://` (or `https://`) `--previous`; same meaning as the agent's [s3 settings](sources/s3.md#configuration). |
| `--consul-token-file`, `--consul-ca-file`, `--consul-datacenter` | | How to read a `consul://` `--previous`; same meaning as the agent's [consul settings](sources/consul.md#configuration). |

Safety checks (warnings go to stderr, prefixed `warning:`):

- a deny list contains `0.0.0.0/0` or `::/0` (it blocks every client of the policy's ports);
- a deny-list entry overlaps a safe-list source of `--agent-config` (the safe list wins there, so the
  entry is partly ineffective);
- a list's size changed by more than `--max-change-percent` versus `--previous` (a truncated or
  runaway feed);
- a list not used by any policy, a policy requesting `on_failure: "open"`, a `deny_listed` policy
  without deny lists.

It is an **error** if the new `version` is not greater than the previous release's: agents would refuse
it. `--previous` checks the previous lists' hashes but not its signature.

### `nfsync diff`

```sh
nfsync diff <old> <new> [--format text|markdown|json] [--max-prefixes 50] [--exit-code]
```

`old` and `new` are release directories or published locations (`file://`, `https://`, `s3://`,
`consul://`, with the same s3 and `--consul-*` flags as `build`). It prints the version, environment and expiry of both sides, policies
added, removed or changed (field by field: `ports`, `mode`, `allow`, `deny`, `on_failure`,
`max_staleness`, `revocation`), and per list whether it was added, removed or changed, with the added
and removed prefixes (at most `--max-prefixes` of each per list in text and markdown; JSON has all),
and proxy listeners, backends and timeouts added, removed or changed (field by field).
If `old` has no `config.json` yet, everything is shown as added.

Prefixes are compared exactly: if `10.0.0.0/24` becomes `10.0.0.0/25`, the diff shows the /24 removed
and the /25 added.

`--format markdown` is meant for a pull request comment. `--exit-code` exits 1 when policies, lists,
the proxy stanza or the environment differ (a new version or expiry alone does not count); otherwise `diff` exits 0 unless
it fails.

### `nfsync publish`

```sh
nfsync publish <release-dir> --dest <file:///path | s3://bucket/prefix/ | https://host/path/ | consul://host:8500/prefix/> [flags]
```

It first verifies the release: `config.json` is a valid, unexpired manifest in plain JSON,
`config.json.sig` is present and well-formed, and every referenced list exists with the right sha256.
With `--public-key key_id:base64` (repeatable) or `--agent-config agent.json` the signature must also
verify against those keys (and, with `--agent-config`, the environment must match). Always pass one of
them in CI, so a release signed with the wrong key is never published.

It then uploads in the [safe order](sources/README.md#publishing-order): every list, then
`config.json.sig`, then `config.json`. Objects that already exist with the same content are skipped, so
publishing again is cheap and only the lists that changed are uploaded.

| Destination | How |
|---|---|
| `file:///srv/nfsync/prod` (or a plain path) | Each file is written to a temporary file in the destination directory and renamed into place. |
| `s3://bucket/prefix/` | `PutObject` with credentials from the AWS SDK chain. Lists get `Cache-Control: public, max-age=31536000, immutable`, the manifest and signature `no-cache`. Existing objects are compared by size and ETag (MD5). |
| `https://host/path/` | HTTP `PUT` of each file, for a server that accepts uploads (WebDAV: nginx `dav_methods PUT`, Apache `mod_dav`, rclone serve webdav, an artifact repository). Credentials in the URL (`https://user:pass@host/...`) are sent as basic auth. A `409 Conflict` creates the parent collection (`lists/`) with `MKCOL` and retries. Existing files are compared by downloading them. |
| `consul://host:8500/prefix/` (`consul+https://` for HTTPS) | Consul KV: lists with `PUT /v1/kv`, then the signature and manifest together in one transaction, check-and-set on the manifest so a concurrent publish is never overwritten. Token from `--consul-token-file`, `CONSUL_HTTP_TOKEN_FILE` or `CONSUL_HTTP_TOKEN`. Values are limited to 512 KiB by default. See [consul](sources/consul.md#publishing). |

| Flag | Description |
|---|---|
| `--dest URL` | Required. Base location the agents read (`source.url`). |
| `--public-key ID:B64`, `--agent-config FILE` | Verify the signature against these keys. |
| `--environment E` | The manifest's environment must be `E`. |
| `--dry-run` | Verify and print the plan (which objects would be uploaded, which are unchanged); upload nothing. |
| `--skip-override-lists` | Don't upload lists that have a per-list `source`. By default they are uploaded to that location (for `s3://`, with the `--region`/`--endpoint`/`--path-style`/`--profile` settings when `--dest` is also `s3://`, like the agent). |
| `--region`, `--endpoint`, `--path-style`, `--profile`, `--timeout` | S3 settings, as for the agent's [s3 source](sources/s3.md#configuration). |
| `--consul-token-file`, `--consul-ca-file`, `--consul-datacenter` | Consul settings, as for the agent's [consul source](sources/consul.md#configuration). |

`publish` never deletes anything. Old list files stay, so agents still on the previous manifest can
fetch them; prune them separately (see [s3](sources/s3.md#publishing)).

### CI example

Lists and policies live in git. Pull requests build an unsigned release and post the diff against what
is published; merges to `main` build, sign and publish. Gitea Actions and GitHub Actions use the same
syntax:

```yaml
# .gitea/workflows/nfsync.yml  (or .github/workflows/nfsync.yml)
name: nfsync
on:
  pull_request:
  push:
    branches: [main]

env:
  DEST: s3://acme-nfsync/prod/
  AWS_REGION: eu-west-1

jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install nfsync
        run: |
          curl -fsSLo /usr/local/bin/nfsync https://example.com/nfsync/nfsync-linux-amd64
          chmod +x /usr/local/bin/nfsync
      # Read-only credentials are enough for build --previous and diff.
      - name: Build
        env:
          AWS_ACCESS_KEY_ID: ${{ secrets.NFSYNC_READ_KEY_ID }}
          AWS_SECRET_ACCESS_KEY: ${{ secrets.NFSYNC_READ_SECRET }}
        run: |
          nfsync build project/ --out release/ --previous "$DEST" \
            --agent-config project/agent.json --fail-on-warning
      - name: Diff
        env:
          AWS_ACCESS_KEY_ID: ${{ secrets.NFSYNC_READ_KEY_ID }}
          AWS_SECRET_ACCESS_KEY: ${{ secrets.NFSYNC_READ_SECRET }}
        run: nfsync diff --format markdown "$DEST" release/ | tee diff.md
      - name: Comment on the pull request
        if: github.event_name == 'pull_request'
        env:
          TOKEN: ${{ secrets.GITHUB_TOKEN }}   # Gitea: a token with write:issue scope
        run: |
          jq -n --rawfile body diff.md '{body: $body}' |
            curl -fsS -X POST -H "Authorization: token $TOKEN" -H 'Content-Type: application/json' \
              --data @- "${{ github.server_url }}/api/v1/repos/${{ github.repository }}/issues/${{ github.event.pull_request.number }}/comments"
          # GitHub: use "${{ github.api_url }}/repos/${{ github.repository }}/issues/<n>/comments" instead
          # of the /api/v1 path, or simply: gh pr comment "${{ github.event.pull_request.number }}" --body-file diff.md
      - name: Sign and publish
        if: github.event_name == 'push'
        env:
          SIGNING_KEY: ${{ secrets.NFSYNC_PROD_SIGNING_KEY }}
          AWS_ACCESS_KEY_ID: ${{ secrets.NFSYNC_PUBLISH_KEY_ID }}
          AWS_SECRET_ACCESS_KEY: ${{ secrets.NFSYNC_PUBLISH_SECRET }}
        run: |
          umask 077
          printf '%s\n' "$SIGNING_KEY" > "$RUNNER_TEMP/prod.pem"
          nfsync build project/ --out release/ --previous "$DEST" \
            --agent-config project/agent.json --sign-key "$RUNNER_TEMP/prod.pem"
          rm -f "$RUNNER_TEMP/prod.pem"
          nfsync publish release/ --dest "$DEST" --agent-config project/agent.json
```

Notes:

- `project/agent.json` is a copy of the agents' config (or just its `environment`, `safe_list` and
  `signing.public_keys`); it is only read. It enables the safe-list check, and `publish` refuses a
  release not signed by a key the agents trust.
- The publish step rebuilds instead of reusing the pull request's output so the version is the merge
  time; pin `--version`/`--now` if you need a reproducible build.
- Third-party feeds (Spamhaus DROP, cloud ranges) are best downloaded by a scheduled job and committed,
  so every change goes through review and the size-change warning. Downloading them in the build step
  works too; then `--max-change-percent` and `--fail-on-warning` are your guard against a truncated
  feed.
- Without S3, use `--dest file:///srv/nfsync/prod` on a host that serves that directory, or
  `--dest https://ci:$DAV_PASSWORD@config.example.com/nfsync/prod/` for a WebDAV server.

## 1. List files

Plain text, one entry per line:

```
# Partner offices. Comments start with '#'.
203.0.113.0/24      # partner A, trailing comments allowed
198.51.100.7        # a single IP means /32 (or /128 for IPv6)
2001:db8::/32       # IPv4 and IPv6 can be mixed
```

- Blank lines and `#` comments are ignored; CRLF line endings and a UTF-8 BOM are fine.
- A prefix with host bits set (`10.0.0.1/8`) is accepted by the agent and masked, with a warning;
  `nfsync validate --strict` makes it an error, so CI catches the typo.
- IPv4-mapped IPv6 (`::ffff:192.0.2.1`) is treated as IPv4. Zoned addresses (`fe80::1%eth0`) are
  rejected.
- Duplicates, overlapping and adjacent prefixes are merged automatically.
- A list file may be gzip-compressed (detected by content).
- An entry can expire (see below).
- Lists of tens of thousands of entries are fine: 60,000 prefixes load into the kernel in under
  100 ms.

`nfsync build` writes normalized copies named by content hash. By hand, name each file after its
content hash so it never changes once published:

```sh
sha=$(nfsync hash lists/office-vpn.txt | cut -d' ' -f1)
cp lists/office-vpn.txt "release/lists/office-vpn.$sha.txt"
```

### Expiring entries

Put an `expires=<time>` token in an entry's trailing comment to make it temporary:

```
203.0.113.7      # abuse ticket 42 expires=2026-12-09T00:00Z
198.51.100.0/24  # expires=2026-12-09T01:00+01:00 partner trial
2001:db8::/48    # expires=2026-12-09T00:00:00.5Z
```

- The token is any whitespace-separated word of the comment that starts with exactly `expires=`
  (lowercase); the rest of the comment is free text. Comment-only lines (`# expires=...`) are
  ignored.
- The time is RFC 3339: date, `T`, time with or without seconds, optional fractional seconds, and
  `Z` or a numeric offset (`2026-12-09T00:00Z`, `2026-12-09T00:00:00Z`, `2026-12-09T01:00+01:00`,
  `2026-12-09T00:00:00.5Z`). It is converted to UTC. A date without a time or zone, an invalid time,
  or two `expires=` tokens on one line is a malformed line.
- The entry is in effect until that instant and gone from then on. Entries without the token are
  permanent.
- Overlaps are resolved per address: an address stays listed as long as the longest-lived entry
  that contains it. So a duplicate keeps the later expiry (permanent wins); an entry inside a
  prefix that lives at least as long disappears into it; and when an expiring prefix contains a
  longer-lived entry, the prefix is split, e.g. `10.0.0.0/24 # expires=X` plus a permanent
  `10.0.0.0/26` becomes `10.0.0.0/26` (permanent), `10.0.0.64/26` and `10.0.0.128/25` (both
  expiring at X). Adjacent prefixes are merged only when they expire at the same time.
- The normalized file written by `nfsync build` carries the token on each expiring line, as
  `<prefix> # expires=<UTC time>`.
- `nfsync build` warns about entries that have already expired at build time (`--now`, default
  the current time) and leaves them out of the published list; `nfsync validate` reports them.
- The agent drops entries once they expire, on every reconcile pass. It also gives each unexpired
  entry an nftables per-element timeout, so the kernel removes it on time even if the agent is
  down. A set holding expiring entries is created with `flags interval,timeout`; a set gaining its
  first expiring entry, or losing its last one, is therefore a structural change: the agent
  replaces the whole table, which resets rule counters.
- Precision: on current kernels the entry stops matching at its expiry (millisecond resolution); on
  older ones (e.g. 4.18) the set's garbage collector removes it, about once a second, so it can
  match for up to a second longer. If a kernel rejects per-element timeouts in interval sets, the
  agent logs it in the apply reason and falls back to removing expired entries itself on its next
  reconcile pass or drift check (`trigger.interval`, `drift_check_interval`), which then only
  happens while it runs.

## 2. The manifest

```json
{
  "$schema": "https://github.com/shadowdao/nfsync/schema/v1.json",
  "schema_version": 1,
  "version": 142,
  "environment": "prod",
  "expires": "2026-12-15T00:00:00Z",
  "filter": {
    "policies": [
      {
        "name": "public-web",
        "ports": { "tcp": [80, 443] },
        "mode": "deny_listed",
        "deny": ["blocklist-abuse", "blocklist-manual"],
        "on_failure": "closed",
        "max_staleness": "24h"
      },
      {
        "name": "admin",
        "ports": { "tcp": [8443], "udp": ["60000-61000"] },
        "mode": "allow_listed",
        "allow": ["office-vpn", "partners"],
        "deny": ["blocklist-manual"]
      }
    ],
    "lists": {
      "blocklist-abuse":  { "ref": "lists/blocklist-abuse.<sha256>.txt",  "sha256": "<sha256>" },
      "blocklist-manual": { "ref": "lists/blocklist-manual.<sha256>.txt", "sha256": "<sha256>" },
      "office-vpn":       { "ref": "lists/office-vpn.<sha256>.txt",       "sha256": "<sha256>" },
      "partners":         { "ref": "lists/partners.<sha256>.txt",         "sha256": "<sha256>" }
    }
  }
}
```

### Top-level fields

| Field | Required | Description |
|---|---|---|
| `schema_version` | yes | `1`. Agents refuse a newer schema version than they understand. |
| `version` | yes | Increasing integer. Agents refuse a lower version than the last one they applied, and the same version with different content ("version N already applied with different content; publish with a higher version"): every change needs a new, higher version. Re-publishing the identical `config.json` (for example re-signed) is fine. |
| `environment` | yes | Must equal the agent's `environment`. Use one per fleet (`prod`, `staging`, ...). |
| `expires` | yes | RFC 3339 time. Agents refuse the manifest after it, and a source still serving it after that no longer counts as reachable for `max_staleness` (`last_error`: "source serves an expired manifest"). Re-publish before it passes (a week is typical, with a daily CI publish). |
| `filter` | no | Policies and lists. |
| `proxy` | no | Listeners and backends of the built-in proxy for agents in [proxy mode](proxy-mode.md); ignored by agents in filter mode. See [below](#proxy-stanza). |

### Policies

| Field | Description |
|---|---|
| `name` | Unique, `[a-z][a-z0-9_-]{0,31}`. |
| `ports` | `{"tcp": [...], "udp": [...]}`, each a port or `"from-to"` range. No two policies may claim the same protocol and port. |
| `mode` | `deny_listed`: allow everyone except the `deny` lists. `allow_listed`: block everyone except the `allow` lists (at least one allow list required). |
| `deny`, `allow` | List names from `lists`. Both may be set: deny is checked first and always wins. |
| `on_failure` | `closed` (default), `closed_new` or `open`, applied when `max_staleness` is exceeded. `closed` drops all traffic to the policy's ports, **including established connections**; `closed_new` drops new connections and lets established ones continue (for long-lived connections, [operations.md](operations.md#staleness-and-long-lived-connections)); `open` accepts everything and is only accepted by agents with `allow_fail_open: true` (others reject the whole manifest). |
| `max_staleness` | Optional. If the agent hasn't reached the source for this long, the policy switches to `on_failure`. Reaching it counts only while the manifest it serves has not passed its `expires`. For a `deny_listed` policy, **closed means its ports are dropped entirely**. |
| `revocation` | Optional. How established connections of newly blocked sources are cut; see below. |

Per packet on a policy's ports: safe list → deny lists (drop) → allow lists (accept) → the mode's
default.

#### Revocation

When a manifest blocks a source that the previous one allowed (added to a deny list, removed from an
`allow_listed` policy's allow list, a new policy on a port), agents cut its established
connections: the rules drop its next packet, the agent deletes the flow's conntrack entries and
destroys the server's TCP socket (the client gets a reset). Per policy:

```json
"revocation": { "drop_established": true, "methods": ["rules", "conntrack", "sockets"], "max_kills": 5000 }
```

| Field | Default | Description |
|---|---|---|
| `drop_established` | `true` | `false` keeps only the rules: no conntrack/socket kills, for long uploads or streams. Their packets are still dropped. |
| `methods` | all | Subset of `rules`, `conntrack`, `sockets`. Intersected with the agent's local `revocation.methods`: a manifest can only narrow it. `rules` is always in force. |
| `max_kills` | `5000` | If more flows or sockets would be killed for this policy in one apply, none are (the block still applies) and agents flag the policy in `/status`. Agents may also cap kills at a share of their conntrack table. |

The safe list and the agent's own connections are never killed. Kills happen right after a list
update, and only after the rollback window for structural changes; a rollback does not restore
killed connections. See [agent configuration](agent-config.md#revocation).

### Lists

| Field | Description |
|---|---|
| `ref` | Path relative to the source base (no leading `/`, no `..`). |
| `sha256` | Lowercase hex sha256 of the file's exact bytes. |
| `source` | Optional base location for this list only; see [per-list sources](sources/README.md#per-list-sources). |

### Proxy stanza

Only for agents in `mode: "proxy"` (nfsync and its built-in proxy in front of services that can't run the agent;
filter-mode agents ignore the stanza, proxy-mode agents reject a manifest without one). It is
hashed separately from `filter` and covered by the same signature:

```json
"proxy": {
  "listeners": [
    { "name": "web", "port": 443, "backend": "app" },
    { "name": "via-cdn", "port": 8443, "backend": "app", "accept_proxy": true,
      "allow": ["partners"], "deny": ["blocklist-abuse"], "max_connections": 20000 }
  ],
  "backends": [
    { "name": "app", "balance": "leastconn",
      "servers": [ { "name": "app-1", "address": "10.0.1.10:443" }, { "name": "app-2", "address": "app-2.internal:443" } ] }
  ],
  "timeouts": { "connect": "5s", "client": "10m", "server": "10m", "proxy_header": "3s" },
  "resolve_interval": "30s"
}
```

Listeners are TCP, or UDP with `mode: "udp"` (`mode: "http"` is rejected with an explanation); routing
by TLS server name, per-client limits, server weights, queues and the health-check types are in
[Proxy mode](proxy-mode.md#the-proxy-stanza). Clients are
filtered by the `filter` policies on the listener ports; `allow`/`deny` on a listener name lists from
`filter.lists` that the proxy enforces on the client address (from the PROXY header on an
`accept_proxy` listener), with revocation and, optionally, `max_staleness`/`on_failure` as on
policies. Validation checks names, ports (one listener per port and address), backend and list
references and server address syntax (DNS names are resolved by the proxy, so a name that does not
resolve is not a validation error), and warns about listener ports no filter policy covers and about
`accept_proxy` listeners without lists. Every field and the failure behaviour are in
[proxy-mode.md](proxy-mode.md#the-proxy-stanza); `nfsync render --config agent.json --proxy config.json` prints the
`config.json` the agent would hand over to the proxy.

The listener fields `max_connections`, `on_failure`, `max_staleness` and `revocation`, and
`timeouts.proxy_header` and `resolve_interval`, are new in 0.3.0. Earlier agents (filter mode
included) reject manifests that use them, so publish them only once every agent reading the
manifest runs 0.3.0 or later.

Unknown fields anywhere are errors, reported with their path (for example
`filter.policies[1].modee: unknown field (did you mean "mode"?)`). Agents also reject manifests that
mention local-only settings such as `safe_list` or `allow_fail_open`.

For authoring, comments and trailing commas (JSONC) are accepted by `nfsync validate` and
`nfsync render`. The **published** `config.json` must be plain JSON.

## 3. Validate

```sh
nfsync validate --strict --environment prod release/config.json
```

This checks the schema and semantics. If the list files are next to the manifest (at their `ref`
paths) it also checks their hashes and contents: empty allow lists, `0.0.0.0/0` in a deny list.
`nfsync render --config agent.json release/config.json` shows the exact ruleset a host would load.

## 4. Sign

Create a key once and keep it secret (CI secret store, KMS-protected file, hardware token):

```sh
nfsync keygen --key-id prod-2026 --out prod-2026.pem
```

The command prints the public key entry for the agents' `signing.public_keys`. The private key file
is created `0600`, and `nfsync sign` refuses key files readable by group or others.

```sh
nfsync sign --key prod-2026.pem release/config.json      # writes release/config.json.sig
```

`sign` refuses to sign a manifest that doesn't parse. Any change to `config.json` after signing, even
whitespace, invalidates the signature, so sign last.

### Rotating keys

1. Generate the new key and add its public key to every agent's `signing.public_keys`, next to the old
   one. Roll that out.
2. Start signing with the new key.
3. Once no agent needs the old key, remove it from the agents' configs.

Use a separate key per environment if different people may publish to each.

## 5. Publish

`nfsync publish` does this for you (see [above](#nfsync-publish)). By hand, upload in this order: list
files, then `config.json.sig`, then `config.json`. Details and examples for each source type: [file](sources/file.md#updating-files-safely),
[http](sources/http.md#publishing), [s3](sources/s3.md#publishing), [consul](sources/consul.md#publishing).

## Rolling back

Agents refuse a lower `version`, so roll back by re-publishing the old content **with a new, higher
version** (and a fresh `expires`), then re-sign. Lists are content-addressed, so the old list files
are probably still there.

In an emergency, a single host can be forced back to a lower version with
`NFSYNC_FORCE_VERSION=true` (or `force_version: true`) in its local config.

Rolling back the rules does not restore connections that were dropped when an IP was blocked.

## Doing it by hand

Without `nfsync build` (for example with your own templating), the same steps are:

```sh
set -euo pipefail
mkdir -p release/lists
manifest=$(cat config.template.json)                # policies + list names, with placeholders
for f in lists/*.txt; do
  name=$(basename "$f" .txt)
  sha=$(nfsync hash "$f" | cut -d' ' -f1)
  cp "$f" "release/lists/$name.$sha.txt"
  manifest=$(jq --arg n "$name" --arg s "$sha" \
    '.filter.lists[$n] = {ref: ("lists/" + $n + "." + $s + ".txt"), sha256: $s}' <<<"$manifest")
done
jq --argjson v "$(date +%s)" --arg e "$(date -u -d '+7 days' +%Y-%m-%dT%H:%M:%SZ)" \
   '.version = $v | .expires = $e' <<<"$manifest" > release/config.json
nfsync validate --strict --environment prod release/config.json
nfsync sign --key "$SIGNING_KEY_FILE" release/config.json
nfsync publish release/ --dest s3://acme-nfsync/prod/ --agent-config agent.json
```

Unlike `build`, this publishes the list files as written (not normalized), and has none of the safety
warnings.
