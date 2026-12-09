# `http` source: HTTP or HTTPS

The agent downloads the published files from a web server, an object store's website endpoint, or a
CDN. This is the simplest way to serve a fleet across clouds and data centres: anything that serves
static files with ETags works (nginx, Apache, Caddy, GitHub/Gitea Pages, CloudFront, Cloudflare,
S3/R2 public or presigned endpoints, an internal artifact server).

## Configuration

```json
{
  "environment": "prod",
  "source": {
    "url": "https://config.example.com/nfsync/prod/",
    "timeout": "30s"
  },
  "signing": { "public_keys": [ { "key_id": "prod-2026", "public_key": "BASE64..." } ] }
}
```

| Setting | Env var | Default | Notes |
|---|---|---|---|
| `source.type` | `NFSYNC_SOURCE_TYPE` | inferred | `http` for both `http://` and `https://` URLs. |
| `source.url` | `NFSYNC_SOURCE_URL` | required | Base URL. A trailing `/` is added if missing. No query string or fragment. |
| `source.manifest` | `NFSYNC_SOURCE_MANIFEST` | `config.json` | Manifest name under the base URL. |
| `source.timeout` | `NFSYNC_SOURCE_TIMEOUT` | `30s` | For each request, including the body download. |

With the base URL above the agent requests:

```
GET https://config.example.com/nfsync/prod/config.json          (If-None-Match: "<last etag>")
GET https://config.example.com/nfsync/prod/config.json.sig
GET https://config.example.com/nfsync/prod/lists/office-vpn.0c44...d2.txt   (only when not cached)
```

Requests carry `User-Agent: nfsync/<version>`. Redirects are followed (up to 10), to other hosts too, but
never from `https://` to `http://` (D23). The standard proxy
variables `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` are honoured; set them in the service's
environment (for example a systemd drop-in with `Environment=HTTPS_PROXY=...`).

## Server requirements

| Response | Agent behaviour |
|---|---|
| `200` with an `ETag` | Downloads; remembers the ETag for the next conditional request. |
| `304 Not Modified` | Nothing changed; the pass ends without further requests. |
| `404` | Reported as not found (`last_error` in `/status`); enforcement unchanged. |
| anything else, timeout, TLS error | Reported as an error; enforcement unchanged; retried next pass. |

- **ETags are strongly recommended.** Without them the agent downloads `config.json` and its
  signature on every pass, compares them with what it applied, and stops there. That is correct but
  wastes bandwidth across a large fleet. nginx, Apache, Caddy, S3, R2 and CloudFront send ETags by
  default.
- **Gzip:** list files may be stored gzip-compressed (detected by content). Plain HTTP
  `Content-Encoding: gzip` is also fine.

## Caching and CDNs

| Object | Suggested `Cache-Control` | Why |
|---|---|---|
| `config.json`, `config.json.sig` | `no-cache` or `max-age=30` | Agents should see a new manifest within one pass. |
| `lists/*.txt` | `public, max-age=31536000, immutable` | Content-addressed: a name never changes content. |

A CDN serving a stale manifest is safe: the agent just applies the change later, and the manifest's
`expires` field bounds how old a config it will accept. Make sure the CDN doesn't serve the new
`config.json` with the old `config.json.sig` (or the reverse) for long. Invalidate or use a short TTL
on both together.

nginx example:

```nginx
location /nfsync/ {
    root /srv/www;
    location ~ /lists/ { add_header Cache-Control "public, max-age=31536000, immutable"; }
    location ~ /config\.json(\.sig)?$ { add_header Cache-Control "no-cache"; }
}
```

## Authentication and access control

The signature already guarantees integrity, so authentication is only needed if the IP lists are
confidential or you don't want the endpoint public. Options:

- **Network restriction (recommended):** serve from a private address, VPN, or restrict by source IP
  at the server, load balancer or security group.
- **HTTPS with basic auth:** put credentials in the URL, `https://user:password@config.example.com/nfsync/prod/`.
  The agent sends them as HTTP basic auth and masks the password in fetch errors (`last_error`,
  logs). A *malformed* URL is echoed in full by the startup validation error, so check the service log
  before sharing it. They are then
  stored in `agent.json` (keep it `0600 root`) or in `NFSYNC_SOURCE_URL`. Go does not forward
  them when a redirect leads to a different host.
- Bearer tokens, custom headers and client certificates (mTLS) are not supported yet. For S3-backed
  storage, use the [`s3` source](s3.md), which signs requests with IAM credentials instead.

Always use `https://` when credentials are in the URL. Plain `http://` is acceptable on trusted
networks without credentials, because integrity comes from the signature.

## Publishing

If the server accepts HTTP `PUT` (WebDAV), `nfsync publish release/ --dest https://user:pass@host/path/`
uploads the release in the right order; see [publishing.md](../publishing.md#nfsync-publish).
Otherwise publish with whatever deploys the site (rsync, a CI artifact upload, `nfsync publish` to a
`file://` directory that the server serves).

Upload lists first, then `config.json.sig`, then `config.json` (see
[publishing order](README.md#publishing-order)). Upload to a temporary name and rename it into place
where the server allows it, so a half-uploaded file is never served. If the server can only overwrite
in place, the agent rejects a half-written manifest (bad signature) and catches up on the next pass.

## Per-list overrides

An `https://` list `source` lets a large or shared list live on another server; see
[per-list sources](README.md#per-list-sources). The URL rules above apply, and credentials in the
override URL are honoured the same way.

## Troubleshooting

```sh
curl -sI https://config.example.com/nfsync/prod/config.json   # expect 200 and an ETag header
nfsync status | jq '.last_error, .stale_seconds, .source_last_success'
journalctl -u nfsync -n 50
```

| `last_error` | Meaning |
|---|---|
| `fetch config.json: source: GET ...: 403 Forbidden` | Access control is blocking the agent (wrong credentials, or its IP isn't allowed). |
| `... context deadline exceeded` / `Client.Timeout` | Server too slow or unreachable; raise `source.timeout` or check routing and proxies. |
| `... x509: certificate signed by unknown authority` | The agent doesn't trust the server's CA. Install the CA in the host's system trust store. |
| `source: not found: config.json` | Wrong base URL (check the trailing path) or not published yet. |
| `signature: ...` | Manifest and signature don't match (CDN mixing versions, or a partial upload), or an untrusted key. |
