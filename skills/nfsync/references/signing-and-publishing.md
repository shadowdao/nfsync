# Signing and publishing

## Contents

- [Key handling rules for Claude](#key-handling-rules-for-claude)
- [Generate a key](#generate-a-key)
- [Sign](#sign)
- [Rotate keys](#rotate-keys)
- [Publish](#publish)
- [Destinations](#destinations)
- [CI pipeline](#ci-pipeline)
- [Rolling back](#rolling-back)

## Key handling rules for Claude

- Never read, print, `cat`, copy, paste, upload, base64-encode or commit a private key file
  (`*.pem` from `nfsync keygen`), and never ask the user to paste one. Don't open it "to check".
- Prefer: the user runs `nfsync keygen` and the signing `build` themselves, or CI signs with the key
  from its secret store. Claude may write the commands and the CI workflow.
- If Claude runs a command that takes `--sign-key FILE`, it passes the path only, and only after the
  user asked for it. A throwaway key for a local dry run in a temp directory is fine; say so and
  delete it afterwards.
- Make sure key files are ignored by git (`*.pem` in `.gitignore`) before anything is committed.
- The **public** key (printed by keygen) is not secret: it goes into every agent's
  `signing.public_keys` and `project/agent.json`.

## Generate a key

```sh
nfsync keygen --key-id prod-2026 --out prod-2026.pem
```

Writes the private key `0600` (never overwrites) and prints the entry for `agent.json`:

```
{ "key_id": "prod-2026", "public_key": "<base64>" }
```

Key ids: `<environment>-<year>`. One key per environment. Store the private key in the CI secret
store, a KMS-protected file or a hardware token; never on the hosts.

## Sign

Either sign during build (preferred, signs last automatically):

```sh
nfsync build project/ --out release/ --sign-key prod-2026.pem --agent-config project/agent.json
```

or sign an existing manifest (any byte change afterwards invalidates it, so sign last):

```sh
nfsync sign --key prod-2026.pem release/config.json      # writes release/config.json.sig
```

`sign` and `build --sign-key` refuse key files readable by group or others
(`permissions 0644 are too open ... (chmod 600)`). `sign` refuses manifests that don't parse.

## Rotate keys

1. `nfsync keygen --key-id prod-2027 --out prod-2027.pem`; add the new public key to every agent's
   `signing.public_keys` next to the old one, and to `project/agent.json`. Roll out the agent config
   (canary first; agent config changes need a restart).
2. Start signing with the new key (swap the CI secret).
3. When no agent needs the old key, remove it from the agent configs.

A compromised key: remove it from agents (agent config rollout), rotate, and republish with a
higher version signed by the new key.

## Publish

Order of operations, every time:

```sh
nfsync validate --strict --environment prod release/config.json
nfsync diff <dest> release/                                    # review with the user
nfsync publish release/ --dest <dest> --agent-config project/agent.json --dry-run
nfsync publish release/ --dest <dest> --agent-config project/agent.json   # after explicit confirmation for prod
```

`publish` verifies the release (valid, unexpired, plain-JSON manifest; well-formed signature; every
list present with the right sha256). With `--agent-config` (or `--public-key key_id:base64`,
repeatable) the signature must verify against those keys and, with `--agent-config`, the environment
must match. `--environment E` checks the environment alone. Always pass one of them.

It uploads every list, then `config.json.sig`, then `config.json` (agents never see a manifest whose
lists are missing), skips objects that already hold the same content, and never deletes anything
(old lists stay for agents on the previous manifest; prune separately). `--dry-run` prints
`would upload` / `unchanged` per object and uploads nothing.

| Flag | Meaning |
|---|---|
| `--dest URL` | Required; the base location agents read (`source.url`). |
| `--agent-config FILE`, `--public-key ID:B64` | Verify the signature (and environment). |
| `--environment E` | Manifest environment must be E. |
| `--dry-run` | Plan only. |
| `--skip-override-lists` | Don't upload lists that have a per-list `source` (default: upload them there). |
| `--region --endpoint --path-style --profile --timeout` | S3 settings (as the agent's s3 source). |
| `--consul-token-file --consul-ca-file --consul-datacenter` | Consul settings. |

## Destinations

| `--dest` | How | Credentials |
|---|---|---|
| `file:///srv/nfsync/prod` or a plain path | temp file + rename in the destination directory | filesystem |
| `s3://bucket/prefix/` | `PutObject`; lists `Cache-Control: public, max-age=31536000, immutable`, manifest and sig `no-cache`; compare by size + ETag | AWS SDK chain; `s3:PutObject` + `s3:GetObject`/`s3:ListBucket` on the prefix. R2/MinIO: `--endpoint` (`--path-style` for MinIO) |
| `https://user:pass@host/path/` | HTTP `PUT` (WebDAV: nginx `dav_methods PUT`, Apache `mod_dav`, rclone); `409` → `MKCOL lists/` and retry | basic auth in the URL (put the password in a CI secret variable) |
| `consul://host:8500/prefix/` (`consul+https://` for TLS) | lists via `PUT /v1/kv`, then sig + manifest in one transaction with check-and-set | `--consul-token-file`, `CONSUL_HTTP_TOKEN_FILE` or `CONSUL_HTTP_TOKEN`; policy `write` on the prefix. Values ≤ 512 KiB by default: big lists need a per-list `source` |

A plain HTTP server without `PUT`: publish to a `file://` directory the server serves, or deploy the
release directory with the site's own tooling in the same order (lists, sig, manifest).

## CI pipeline

Pull requests: build unsigned with `--previous` and `--fail-on-warning`, post `diff --format
markdown`. Merges to `main`: rebuild, sign, publish. Same YAML for GitHub and Gitea Actions:

```yaml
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
        run: |   # pin a version and verify SHA256SUMS + signature, see deploy.md
          ./scripts/install-nfsync.sh
      - name: Build
        env:
          AWS_ACCESS_KEY_ID: ${{ secrets.NFSYNC_READ_KEY_ID }}
          AWS_SECRET_ACCESS_KEY: ${{ secrets.NFSYNC_READ_SECRET }}
        run: nfsync build project/ --out release/ --previous "$DEST" --agent-config project/agent.json --fail-on-warning
      - name: Diff
        env:
          AWS_ACCESS_KEY_ID: ${{ secrets.NFSYNC_READ_KEY_ID }}
          AWS_SECRET_ACCESS_KEY: ${{ secrets.NFSYNC_READ_SECRET }}
        run: nfsync diff --format markdown "$DEST" release/ | tee diff.md
      - name: Comment on the pull request
        if: github.event_name == 'pull_request'
        run: gh pr comment "${{ github.event.pull_request.number }}" --body-file diff.md
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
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

- `./scripts/install-nfsync.sh` is a placeholder for the user's pinned, verified install step.
  On Gitea, replace the `gh pr comment` step with a POST to `/api/v1/repos/<owner>/<repo>/issues/<n>/comments`.
- Read-only credentials for build/diff; publish credentials only in the publish step; the signing
  key only in the step that signs. Don't run `build` on untrusted forks in a job holding secrets.
- Rebuilding at publish makes the version the merge time. Schedule a daily run (`on: schedule`) so
  `expires` (default 7 days) never runs out, and a feed-refresh job that commits feed updates.
- One workflow per environment (different `DEST`, key, `project/` or `environment`), staging first.

## Rolling back

Agents refuse a lower `version`. Roll back by rebuilding the old project content (git revert) and
publishing it with a **new, higher version** and fresh `expires`, signed. Old list files are usually
still in the source. Emergency on one host only: `force_version: true` (or
`NFSYNC_FORCE_VERSION=true`) in its local config, then restart the agent; remove it afterwards.
Connections cut by revocation are not restored.
