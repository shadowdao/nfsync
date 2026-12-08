# `file` source: a local directory

The agent reads the published files from a directory on the host. Use it when something else already
gets the files onto the machine:

- configuration management (Ansible, Salt, Puppet, Chef) copies a release directory into place;
- the files are baked into the machine image (AMI, golden image) for hosts that never change;
- a sync job (`rsync`, `aws s3 sync`, `git pull` of a release repo) runs on a timer;
- a shared mount (NFS, EFS, CIFS) or a volume mounted into a container;
- testing and development.

## Configuration

```json
{
  "environment": "prod",
  "source": {
    "type": "file",
    "url": "/srv/nfsync/prod"
  },
  "signing": { "public_keys": [ { "key_id": "prod-2026", "public_key": "BASE64..." } ] }
}
```

| Setting | Env var | Default | Notes |
|---|---|---|---|
| `source.type` | `NFSYNC_SOURCE_TYPE` | inferred | `file`. Inferred when the URL has no `scheme://`. |
| `source.url` | `NFSYNC_SOURCE_URL` | required | A directory path, or `file:///abs/path`. `file://host/...` is rejected. |
| `source.manifest` | `NFSYNC_SOURCE_MANIFEST` | `config.json` | Manifest file name inside the directory. |
| `source.timeout` | `NFSYNC_SOURCE_TIMEOUT` | `30s` | Per fetch. |

The same as flags: `nfsync run --source-url /srv/nfsync/prod`.

## Directory layout

```
/srv/nfsync/prod/
├── config.json
├── config.json.sig
└── lists/
    ├── blocklist-manual.6b1f...9a.txt
    └── office-vpn.0c44...d2.txt
```

`ref` paths in the manifest are relative to this directory. They must be relative, use `/`, and must
not contain `..`; anything else is rejected before the file system is touched.

## Change detection

The agent hashes `config.json` on every pass and only does more work when the hash changes. Reading a
small manifest every minute costs nothing noticeable. Lists are read only when the manifest references
a sha256 that is not in the local cache.

## Updating files safely

The agent may read the directory at any moment, so replace files atomically:

- Write each file to a temporary name **in the same directory** and `mv` it into place (rename is
  atomic on one file system). `cp` straight over `config.json` can be read half-written; the agent then
  rejects it (bad signature or JSON) and retries on the next pass, but it is noisy.
- Follow the [publishing order](README.md#publishing-order): lists first, then `config.json.sig`,
  then `config.json`. `nfsync publish release/ --dest file:///srv/nfsync/prod` does both (temporary
  file + rename, in that order).
- Alternatively, publish each release into a new directory and switch a symlink
  (`ln -sfn release-142 current && mv -T`), with `source.url` pointing at `current`.

Example with Ansible:

```yaml
- name: nfsync lists
  ansible.builtin.copy: { src: "release/lists/", dest: /srv/nfsync/prod/lists/, mode: "0644" }
- name: nfsync signature
  ansible.builtin.copy: { src: release/config.json.sig, dest: /srv/nfsync/prod/config.json.sig, mode: "0644" }
- name: nfsync manifest
  ansible.builtin.copy: { src: release/config.json, dest: /srv/nfsync/prod/config.json, mode: "0644" }
```

(`ansible.builtin.copy` writes through a temporary file and renames it.)

## Permissions

The agent only needs to read the directory. A typical setup is `root:root`, directories `0755`,
files `0644`. Nothing in it is secret except the lists' contents, if you consider those confidential.
**Never** put the signing private key on the hosts.

## Per-list overrides

With a `file` main source, a list's `source` may be another local directory (absolute path or
`file:///`), an `https://` URL or an `s3://` location. See [per-list sources](README.md#per-list-sources).

## Troubleshooting

| `/status` `last_error` | Meaning |
|---|---|
| `fetch config.json: source: not found: config.json` | The directory or the manifest doesn't exist. |
| `signature: ...` | `config.json` and `config.json.sig` don't match (often a half-finished copy), or the key isn't in `signing.public_keys`. |
| `fetch list "x": source: not found` | The manifest references a list file that isn't in `lists/`. |
| `list "x": downloaded sha256 ... does not match` | The list file was edited after signing. Lists are immutable: publish a new file and a new manifest. |
| `source: invalid object path` | A `ref` is absolute or contains `..`. |
