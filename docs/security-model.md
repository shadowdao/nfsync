# Security model

nfsync runs as root (or with `CAP_NET_ADMIN`) on every host and programs its packet filter from data
fetched over the network. This page describes what it trusts, what an attacker in various positions
can and cannot do, and the known limitations. Design decisions referenced as Dn are in
[`nfsync-spec.md`](../nfsync-spec.md) section 18.

## Trust anchors

| Party | Trusted for | Why |
|---|---|---|
| **Local root / agent config** (`agent.json`, flags, environment) | Everything | It holds the trusted public keys, the safe list, `environment`, `allow_fail_open`, `default_inbound` and the source location. Nothing remote can change these (section 4.1). |
| **Signing key holder** (CI) | The content of manifests for the environments the agents serve | Whatever the key signs is applied, within the limits the local config sets. |
| **Config source** (HTTP server, S3 bucket, Consul KV, directory) and the network path to it | Availability only | Integrity comes from the signature; the source is assumed hostile. |
| **State directory** (`state_dir`) | Local-root-only storage | Same trust as the agent config; the agent refuses a directory others can write (D23). |

## What the signature covers

- The signature (`config.json.sig`, ed25519, D5) is over the **exact bytes** of `config.json`. There
  is no canonicalization: the agent verifies the bytes it fetched and then parses those same bytes,
  so nothing unsigned can be substituted between verification and use.
- Every field of the manifest is signed: `version`, `expires`, `environment`, policies, the proxy
  stanza, and every list's `ref`, `sha256` and optional `source` override.
- **List files** are covered transitively: each is pinned by its sha256 in the signed manifest and
  checked after download, again when read from the local cache, and again when a last-known-good is
  loaded. `ref` and `source` only say where the bytes come from; they cannot change what is applied.
- The signature file itself is not covered (it cannot be). Its `key_id` only selects which trusted key
  to try. It is parsed strictly (exact field names, no duplicates or unknown fields, canonical base64 of
  exactly 64 bytes) and is at most 4 KiB.
- Go's `crypto/ed25519` rejects non-canonical `S` values, so signatures are not malleable. Trusted
  keys that are small-order points (for example 32 zero bytes) are refused, because anyone could
  produce signatures that verify under them (D23).

Not covered by the signature: HTTP headers (ETags are used only to skip downloads; a lying ETag can at
most cause a download or delay one), object names and the source's listing.

## Replay, rollback and freeze

- **Rollback**: a manifest whose `version` is lower than the last applied one is refused (unless
  `force_version` is set locally). The last applied version and its manifest sha256 live in
  `state_dir/state.json`.
- **Version reuse**: the last applied `version` is accepted again only with the same manifest bytes
  (a re-apply, e.g. re-signed or after a restart); different content under the same version is refused
  ("publish with a higher version"), unless `force_version` is set locally. A version number therefore
  names exactly one manifest per host (D23).
- **Replay into another environment**: `environment` is required in the manifest and in the agent
  config and must match exactly.
- **Replay of old manifests**: a new manifest must not be past its `expires` (default 7 days after
  build). After a loss of `state_dir` (a tmpfs on reboot, a re-provisioned host), anti-rollback starts
  over, and any validly signed manifest for the environment that has not expired can be applied once.
  The same holds for a new instance with an empty `state_dir`. Keep `expires` short if that matters;
  a higher version published afterwards supersedes it. An image built with `nfsync seed-state` starts
  with the version current at build time ([operations.md](operations.md#baking-last-known-good-into-an-image)).
- **Last-known-good at boot** is re-verified (signature, environment, list hashes) before use, but its
  expiry is not enforced (D8): enforcing an old config beats falling back to the baseline.
  `max_staleness` and `on_failure` handle a config that is no longer refreshed: with no source contact
  since the agent started, staleness counts from the manifest's `expires` once that has passed.
- **Freeze**: whoever controls the source or the network path can always withhold new manifests.
  The agent keeps enforcing what it has and reports staleness through `stale_seconds` and
  `max_staleness`. Serving the current manifest again (unchanged bytes, the same ETag, `304 Not
  Modified`, or a Consul watch reporting no change) counts as source contact only until that
  manifest's `expires`; after it, each pass sets `last_error` to "source serves an expired manifest
  (version N expired at ...)", `source_last_success` stays where it was, and policies fall to
  `on_failure` after `max_staleness` (D23). Replaying the current manifest therefore cannot hide a
  freeze for longer than its remaining lifetime plus `max_staleness`.

## Attacker capabilities

### Network attacker, or control of the bucket / Consul KV / web server

Can: withhold or delay updates (see Freeze); replay older signed manifests (refused by version and
expiry); make the agent download, before the signature or hash check fails, up to 16 MiB for the
manifest, 4 KiB for its signature and 256 MiB per list file (lists are only fetched once a manifest
has verified, so the list limit is reachable only with the signing key's cooperation or from a list
`source` override host it names); observe manifests and lists when the transport is plain HTTP; with plain
`consul://`, read the Consul ACL token.

Cannot: change any rule, list entry, safe-list entry or local setting; make the agent fail open;
make the agent read local files (list `source` overrides are signed, and local paths are allowed only
when the agent's own source is a local directory, D12); make the agent follow an `https` to `http`
redirect or send the Consul token to another host (D23).

Recommendations: use HTTPS (or S3, or `consul+https://`) so lists stay confidential and the ETag-based
fast path can't be abused; restrict who can write the bucket or KV prefix anyway, since writing is
enough to freeze or replay.

### Signing-key holder

The key decides what agents enforce, within local limits: it cannot remove or override the safe list,
grant fail-open (`allow_fail_open` is local), change `default_inbound`, the table name, revocation
capabilities beyond the local ones, or anti-rollback. It *can* block or allow any other traffic,
including on ports that the local config alone would drop: a `deny_listed` policy accepts every
source not on its deny list, and an allow list of `0.0.0.0/0` accepts everyone on that port. **The
signing key is therefore a fleet-wide firewall key for every port outside the safe list.** The local
config guarantees only what the safe list allows and that fail-open needs local consent; there is no
local per-port ceiling yet (a candidate for a later release). The key can also deny `0.0.0.0/0`
(warned about at build time; the safe list still wins), kill connections within `max_kills`, and
point list downloads at arbitrary `http(s)://` or `s3://` URLs (the agent issues a GET; the response
is discarded unless its hash matches). Protect the key like any production
credential: generate it with `nfsync keygen` (written `0600`, never overwritten), keep it in the CI
secret store, use one key per environment, and rotate by listing two keys in `signing.public_keys`.

### Local unprivileged user

Cannot write `state_dir` (checked at startup, D23), the agent config, or the private key file
(`nfsync build --sign-key` refuses key files readable by group or others). The status endpoint binds
to `127.0.0.1` by default and is read-only; it does not expose source URLs or credentials.

### List content

Lists are parsed strictly: one address or prefix per line, lines of at most 64 KiB, zoned addresses
refused, IPv4-mapped IPv6 converted to IPv4 (a mapped prefix shorter than `/96` is refused), host bits
masked (rejected by `build`). Gzip input is capped at 256 MiB decompressed (D23).

## Secrets

- Source credentials: S3 uses the AWS SDK credential chain only; Consul tokens come only from a file
  or the standard environment variables, never from `agent.json`; HTTP basic-auth passwords in the URL
  are masked in errors.
- No credentials appear in `/status` or `/metrics`.
- Errors that echo server responses (Consul) are truncated and stripped of control characters.

## Authoring side (CI)

- `nfsync build` trusts the project directory like code: list `file` entries may name any path the
  CI user can read, and parse errors quote the offending lines. Review project changes like code, and
  don't run `build` on untrusted pull requests in a job that holds secrets.
- `nfsync diff` and `build --previous` read remote releases **without** checking signatures (they
  only compare). A remote release cannot make them read local files (D23), but its contents (and
  version, for `--previous`) are attacker-controlled if the bucket is.
- `nfsync publish --agent-config` (or `--public-key`) verifies the signature before uploading; without
  it the signature is only checked for well-formedness. Consul publishes write the signature and
  manifest in one transaction with check-and-set on the manifest.

## Known limitations

- A source that keeps serving the current manifest hides a freeze until that manifest's `expires`
  (above); keep `expires_in` and `max_staleness` short where that matters.
- Anti-rollback state is lost with `state_dir` (see Replay).
- A trusted key is valid for every environment an agent is configured for; use separate keys per
  environment to limit a key compromise.
