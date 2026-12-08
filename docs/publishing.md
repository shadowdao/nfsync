# Writing and publishing a config

A published config is three kinds of file, served by any [source](sources/README.md):

```
config.json                     the manifest: policies, list references, version, expiry
config.json.sig                 detached ed25519 signature over the exact bytes of config.json
lists/<name>.<sha256>.txt       IP lists, immutable, named by content hash
```

> M3 will add `nfsync build`, `diff` and `publish` to automate the steps below. Until then they are
> done with `nfsync hash`, `validate` and `sign` plus your usual upload tool.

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
- Lists of tens of thousands of entries are fine: 60,000 prefixes load into the kernel in under
  100 ms.

Name each file after its content hash so it never changes once published:

```sh
sha=$(nfsync hash lists/office-vpn.txt | cut -d' ' -f1)
cp lists/office-vpn.txt "release/lists/office-vpn.$sha.txt"
```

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
| `version` | yes | Increasing integer. Agents refuse a lower version than the last one they applied. |
| `environment` | yes | Must equal the agent's `environment`. Use one per fleet (`prod`, `staging`, ...). |
| `expires` | yes | RFC 3339 time. Agents refuse the manifest after it. Re-publish before it passes (a week is typical, with a daily CI publish). |
| `filter` | no | Policies and lists. |

### Policies

| Field | Description |
|---|---|
| `name` | Unique, `[a-z][a-z0-9_-]{0,31}`. |
| `ports` | `{"tcp": [...], "udp": [...]}`, each a port or `"from-to"` range. No two policies may claim the same protocol and port. |
| `mode` | `deny_listed`: allow everyone except the `deny` lists. `allow_listed`: block everyone except the `allow` lists (at least one allow list required). |
| `deny`, `allow` | List names from `lists`. Both may be set: deny is checked first and always wins. |
| `on_failure` | `closed` (default) or `open`, applied when `max_staleness` is exceeded. `open` is only accepted by agents with `allow_fail_open: true`; others reject the whole manifest. |
| `max_staleness` | Optional. If the agent hasn't reached the source for this long, the policy switches to `on_failure`. For a `deny_listed` policy, **closed means its ports are dropped entirely**. |

Per packet on a policy's ports: safe list → deny lists (drop) → allow lists (accept) → the mode's
default.

### Lists

| Field | Description |
|---|---|
| `ref` | Path relative to the source base (no leading `/`, no `..`). |
| `sha256` | Lowercase hex sha256 of the file's exact bytes. |
| `source` | Optional base location for this list only; see [per-list sources](sources/README.md#per-list-sources). |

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

Upload in this order: list files, then `config.json.sig`, then `config.json`. Details and examples
for each source type: [file](sources/file.md#updating-files-safely),
[http](sources/http.md#publishing), [s3](sources/s3.md#publishing).

## Rolling back

Agents refuse a lower `version`, so roll back by re-publishing the old content **with a new, higher
version** (and a fresh `expires`), then re-sign. Lists are content-addressed, so the old list files
are probably still there.

In an emergency, a single host can be forced back to a lower version with
`NFSYNC_FORCE_VERSION=true` (or `force_version: true`) in its local config.

Rolling back the rules does not restore connections that were dropped when an IP was blocked.

## Example CI job (until `nfsync build` lands)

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
aws s3 cp release/lists/ s3://acme-nfsync/prod/lists/ --recursive
aws s3 cp release/config.json.sig s3://acme-nfsync/prod/
aws s3 cp release/config.json s3://acme-nfsync/prod/
```

Using the Unix time as `version` keeps it increasing without tracking state.
