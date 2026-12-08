# Config sources

A *source* is where the agent fetches the published config from. All source types serve the same
files, laid out the same way, relative to a **base location**:

```
<base>/config.json                      the manifest (small, changes often)
<base>/config.json.sig                  its detached ed25519 signature
<base>/lists/<name>.<sha256>.txt        IP lists, named by content hash (immutable)
```

The manifest file name can be changed with `source.manifest` (the signature is always the manifest
name plus `.sig`). List paths come from each list's `ref` in the manifest; `lists/<name>.<sha256>.txt`
is the convention, not a requirement.

| Type | `source.url` example | Change detection | Guide |
|---|---|---|---|
| `file` | `/srv/nfsync/prod` or `file:///srv/nfsync/prod` | sha256 of the file | [file.md](file.md) |
| `http` | `https://config.example.com/nfsync/prod/` | HTTP ETag / `If-None-Match` | [http.md](http.md) |
| `s3` | `s3://my-bucket/nfsync/prod/` | S3 ETag / `If-None-Match` | [s3.md](s3.md) |
| `consul` | `consul://127.0.0.1:8500/nfsync/prod/` | Key `ModifyIndex`; blocking queries with `trigger.type: "watch"` | [consul.md](consul.md) |

`source.type` can be left out: it is inferred from the URL (`http://`/`https://` → `http`, `s3://` →
`s3`, `consul://`/`consul+https://` → `consul`, anything else → `file`). For `consul` the base
location is a KV key prefix and the files are keys under it.

## What the agent does with a source

Every pass (default every 60 seconds ± 20% jitter, see `trigger` in the
[agent config](../agent-config.md); with a `consul` source and `trigger.type: "watch"`, whenever the
manifest key changes and at least every 5 minutes, see [consul.md](consul.md#watch-trigger)):

1. **Fetch `config.json` conditionally.** If it hasn't changed, the pass ends here: nothing else is
   downloaded and nothing is re-applied.
2. **Fetch `config.json.sig`** and verify the signature against `signing.public_keys` before parsing
   the manifest.
3. **Fetch lists, only when needed.** Lists already in the local cache (`<state_dir>/lists/`, keyed by
   sha256) are not downloaded again. Each downloaded list must match the sha256 in the manifest.
4. Validate, apply and save as last-known-good.

Every object is capped at 256 MiB, and each fetch has a timeout (`source.timeout`, default 30s).

## Security model

Integrity comes from the **signature**, not from the transport. The signed manifest pins every list
by sha256, so a source that is tampered with, a man-in-the-middle, or a stale CDN cache can at worst
make the agent reject a config and keep its last-known-good. It cannot make it enforce something you
didn't sign. The manifest also carries:

- `environment`: must equal the agent's `environment`, so a config signed for `dev` cannot be
  replayed to `prod`.
- `expires`: the agent refuses a manifest past its expiry date, so an old but validly signed config
  cannot be served forever.
- `version`: the agent refuses a version lower than the last one it applied (anti-rollback).

Pick a source with access controls that fit how confidential your lists are, since the transport only
provides confidentiality (TLS), not integrity.

## Per-list sources

A list can live somewhere other than the main source, for example a large shared blocklist in another
bucket:

```json
"lists": {
  "spamhaus-drop": {
    "ref": "lists/spamhaus-drop.3f2a...e1.txt",
    "sha256": "3f2a...e1",
    "source": "s3://shared-feeds/nfsync/"
  }
}
```

`source` takes a base location like `source.url` (`https://`, `s3://`, or a local path; not
`consul://`, since overrides exist for lists too large for the main source). The list is
fetched from `<source>/<ref>` and is still verified against the manifest's sha256.

- An `s3://` override inherits `region`, `endpoint`, `path_style` and `profile` from the main source
  when the main source is also `s3`; otherwise it uses the SDK defaults. The `timeout` is always
  inherited.
- A **local path** override is only accepted when the agent's own source is `file`. A remote manifest
  cannot make the agent read arbitrary local files.

## Publishing order

Upload in this order so agents never see a manifest that points at missing lists:

1. the list files (new names, since they are content-addressed, so nothing in use is overwritten);
2. `config.json.sig`;
3. `config.json`.

Between steps 2 and 3 an agent may briefly fetch the old manifest with the new signature (or the
reverse). The signature check rejects that pair, the agent keeps enforcing what it has, and the next
pass picks up the matching pair. (`nfsync publish` to `consul://` writes both in one transaction, so
there this window does not exist.) Keep old list files for a while so agents still running the previous
config can fetch them after a restart.

Rolling back means publishing an older config **with a higher `version`** (re-sign it), because agents
refuse lower versions. See [publishing.md](../publishing.md).
