# Project, lists and building a release

## Contents

- [Project layout](#project-layout)
- [Project file](#project-file)
- [Policies](#policies)
- [List files](#list-files)
- [Expiring entries](#expiring-entries)
- [Build](#build)
- [Validate, render, diff](#validate-render-diff)
- [What build produces](#what-build-produces)

## Project layout

```
project/
  nfsync.project.json        policies, list names → files, optional proxy stanza
  agent.json                 copy of the agents' config (environment, safe_list, signing.public_keys); read-only input for build/publish
  lists/office-vpn.txt       hand-maintained lists
  feeds/threat-feed.txt      third-party feeds, refreshed and committed by a scheduled job
```

Scaffold from the skill's templates: `templates/filter-project/` (filter mode) or
`templates/proxy-project/` (proxy mode), plus the matching `templates/agent/agent-*.json` as
`project/agent.json`. Replace the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`, `2001:db8::/32`) with the user's.

## Project file

`nfsync.project.json`. JSONC allowed (comments, trailing commas); parsing is strict (unknown or
duplicate keys are errors with their path, e.g. `policies[0].modee: unknown field (did you mean "mode"?)`).

| Field | Required | Meaning |
|---|---|---|
| `environment` | yes | Copied into the manifest; must equal the agents' `environment`. |
| `expires_in` | no | Manifest lifetime from build time (Go duration). Default `168h`. |
| `policies` | yes | The manifest's `filter.policies`, copied unchanged. |
| `lists` | yes | name → `{ "file": "relative/path", "source": "<optional per-list source>" }`. |
| `proxy` | no | The manifest's proxy stanza, copied unchanged ([proxy-mode.md](proxy-mode.md)). |
| `$schema` | no | Ignored. |

<!-- nfsync-check: project -->
```json
{
  "environment": "prod",
  "expires_in": "168h",
  "policies": [
    {
      "name": "public-web",
      "ports": { "tcp": [80, 443] },
      "mode": "deny_listed",
      "deny": ["spamhaus", "blocklist-manual"],
      "on_failure": "closed_new",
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
    "office-vpn":       { "file": "lists/office-vpn.txt" },
    "partners":         { "file": "lists/partners.txt" },
    "blocklist-manual": { "file": "lists/blocklist-manual.txt" },
    "spamhaus":         { "file": "feeds/spamhaus-drop.txt", "source": "s3://shared-feeds/nfsync/" }
  }
}
```

## Policies

| Field | Meaning |
|---|---|
| `name` | Unique, `[a-z][a-z0-9_-]{0,31}`. |
| `ports` | `{"tcp": [...], "udp": [...]}`; ports or `"from-to"` ranges. No two policies may claim the same proto/port. |
| `mode` | `deny_listed`: everyone except `deny` lists. `allow_listed`: only `allow` lists (≥1 required). |
| `deny`, `allow` | List names. Deny is checked first and wins. |
| `on_failure` | `closed` (default), `closed_new`, `open` (needs agent `allow_fail_open: true`). Applied after `max_staleness`. |
| `max_staleness` | Optional duration; no value = keep enforcing last-known-good forever. |
| `revocation` | `{ "drop_established": true, "methods": ["rules","conntrack","sockets"], "max_kills": 5000 }` (all optional; methods can only narrow the agent's). |

Per packet on a policy's ports: safe list → deny lists (drop) → allow lists (accept) → mode default.
Then established/related accept, then `default_inbound` (agent; default `drop`). Policies are
evaluated before established traffic, so blocking cuts existing connections on the next packet.

## List files

```
# Partner offices. Comments start with '#'.
203.0.113.0/24      # partner A, trailing comments allowed
198.51.100.7        # a single IP means /32 (or /128 for IPv6)
2001:db8::/32       # IPv4 and IPv6 can be mixed
```

- Blank lines and `#` comments ignored; CRLF and UTF-8 BOM fine; gzip detected by content.
- Host bits set (`10.0.0.1/8`) is an **error** in `nfsync build` (default `--strict`), reported as
  `file:line` with a suggestion; `--strict=false` masks it with a warning.
- Duplicates, overlaps and adjacent prefixes are merged; IPv4-mapped IPv6 becomes IPv4; zoned
  addresses are rejected.
- An allow list must not be empty (rejected); a deny list containing `0.0.0.0/0` or `::/0` is warned
  about (blocks every client of the policy).

## Expiring entries

```
203.0.113.7      # abuse ticket 42 expires=2026-12-09T00:00Z
198.51.100.0/24  # expires=2026-12-09T01:00+01:00 partner trial
2001:db8::/48    # expires=2026-12-09T00:00:00.5Z
```

- Token: a whitespace-separated word of the trailing comment starting with exactly `expires=`
  (lowercase). Comment-only lines are ignored.
- RFC 3339 with a time and `Z` or offset (seconds and fractions optional). A date without time or
  zone, or two tokens on one line, is a malformed line.
- In effect until that instant. Overlaps resolve per address to the longest-lived entry (permanent
  wins); an expiring prefix containing a permanent entry is split.
- `build` warns about already-expired entries and leaves them out; the agent drops entries on
  expiry and also gives each a kernel timeout (removal on time even if the agent is down; up to
  ~1 s late on 4.18).
- A set gaining its first or losing its last expiring entry is a structural change (table replaced,
  counters reset, rollback self-check applies).

## Build

```sh
nfsync build project/ --out release/                                   # unsigned, for review/PRs
nfsync build project/ --out release/ --previous <published-location> \
  --agent-config project/agent.json --fail-on-warning                  # CI check
nfsync build project/ --out release/ --previous <published-location> \
  --agent-config project/agent.json --sign-key <key file>              # signed (user or CI runs this)
```

| Flag | Use |
|---|---|
| `--out DIR` | Required. Building again adds new list files, replaces the manifest; unsigned build removes a stale `.sig`. |
| `--previous LOC` | Published release (dir, `file://`, `https://`, `s3://`, `consul://`). Enforces a higher version, enables size-change warnings. A location without `config.json` is skipped with a note. |
| `--agent-config FILE` | Safe-list overlap warning, environment mismatch warning, warns if `--sign-key` isn't trusted. |
| `--sign-key FILE` | Writes `config.json.sig`. Key file must be `0600` (not group/other readable). |
| `--version N`, `--now RFC3339` | Pin for reproducible output; default version = Unix seconds of the build. |
| `--max-change-percent P` | Default 50 (and ≥10 entries); `0` disables. |
| `--strict=false` | Mask host bits instead of failing. |
| `--fail-on-warning` | Exit non-zero and write nothing on any warning. |
| `--region --endpoint --path-style --profile --timeout` / `--consul-token-file --consul-ca-file --consul-datacenter` | How to read an `s3://` / `consul://` `--previous`. |

Warnings (stderr, `warning:`) to act on: deny list with `0.0.0.0/0`; deny entry overlapping the safe
list (safe list wins); list size jump vs `--previous`; list not used by any policy or listener;
policy with `on_failure: "open"`; `deny_listed` without deny lists; listener port not covered by a
filter policy; `accept_proxy` listener without lists; environment differs from `--agent-config`.

## Validate, render, diff

```sh
nfsync validate --strict --environment staging release/config.json   # offline; checks list hashes if lists are next to it
nfsync render --config project/agent.json release/config.json        # exact nft ruleset a host would load
nfsync render --baseline --config project/agent.json                 # baseline (safe list only); also validates agent.json
nfsync render --config project/agent-proxy.json --proxy release/config.json   # proxy handoff config.json (proxy mode)
nfsync diff <published-location> release/                            # what changes
nfsync diff --format markdown <published-location> release/ > diff.md   # PR comment
```

- `render` needs an agent config (`--config`, default `/etc/nfsync/agent.json`); it never touches
  the kernel.
- `diff` shows version/environment/expiry, policies field by field, per-list added/removed prefixes
  (`--max-prefixes`, default 50; JSON has all), and proxy listeners/backends/timeouts. Prefixes are
  compared exactly (/24 → /25 shows as removed + added). `--exit-code` exits 1 when policies, lists,
  proxy stanza or environment differ. Old side without `config.json` = everything added.
- `diff` and `build --previous` do **not** verify the remote signature; they only compare.

## What build produces

```
release/
  config.json                  canonical JSON, fixed key order
  config.json.sig              with --sign-key
  lists/<name>.<sha256>.txt    normalized, content-addressed
```

The manifest (`config.json`) looks like this; `<sha256>` stands for the list's hash, which build
fills in. Hand-written manifests are possible (`nfsync hash` + `nfsync sign`) but lose the
normalization and safety warnings; prefer build.

<!-- nfsync-check: manifest -->
```json
{
  "$schema": "https://github.com/shadowdao/nfsync/schema/v1.json",
  "schema_version": 1,
  "version": 1796900000,
  "environment": "prod",
  "expires": "2026-12-17T00:00:00Z",
  "filter": {
    "policies": [
      { "name": "public-web", "ports": { "tcp": [80, 443] }, "mode": "deny_listed",
        "deny": ["blocklist-manual"], "on_failure": "closed_new", "max_staleness": "24h" },
      { "name": "admin", "ports": { "tcp": [8443] }, "mode": "allow_listed", "allow": ["office-vpn"] }
    ],
    "lists": {
      "blocklist-manual": { "ref": "lists/blocklist-manual.<sha256>.txt", "sha256": "<sha256>" },
      "office-vpn":       { "ref": "lists/office-vpn.<sha256>.txt",       "sha256": "<sha256>" }
    }
  }
}
```

Manifest rules agents enforce: `version` strictly increases (same version only with identical
bytes); `environment` matches; not past `expires`; `schema_version` 1; unknown fields and local-only
keys (`safe_list`, `allow_fail_open`) rejected; the published file must be plain JSON.
