# Design note: a built-in TCP proxy replaces HAProxy in proxy mode

- **Status:** Accepted with the decisions below; implementation in progress on branch `builtin-proxy`
- **Date:** 2026-12-09
- **Target release:** 0.3.0 (see [Migration and removal](#9-migration-and-removal-plan))
- **Decided by the project owner:** HAProxy is dropped entirely. There is no `proxy.engine`
  switch and no HAProxy fallback.
- **Related:** [spec section 14](../../nfsync-spec.md#14-proxy-mode-option-2-later), decisions D14,
  D18, D23, D24 and D25 in the spec's decisions log, [proxy-mode.md](../proxy-mode.md),
  [aws-nlb-proxy.md](../aws-nlb-proxy.md).

Line numbers below refer to the tree as of this date.

## Decisions (2026-12-09)

Taken by the project owner after review. They override anything below that says otherwise.

1. **No migration period.** Nobody runs proxy mode in production yet, so 0.3.0 removes HAProxy
   outright: the HAProxy agent settings are rejected in 0.3.0 (no warn-then-reject cycle), and
   there are no upgrade steps for existing HAProxy hosts.
2. **Zero-downtime binary upgrades are in 0.3.0** (revised the same day): `systemctl reload
   nfsync-proxy` starts the new binary, which inherits the listening sockets themselves (file
   descriptors), so the ports never close and no connection waiting to be accepted is lost, on
   every supported kernel. The old process stops accepting and drains. No `SO_REUSEPORT`, no
   control socket. `systemctl restart` stays available as a drained restart (section 5.3).
3. **Staleness keeps counting while the agent is down** (section 5.6). Only listeners that set
   `max_staleness` are affected.
4. **Connection logging defaults to `all`**, with the rate limits in section 3.7.
5. **`CAP_NET_BIND_SERVICE` is on by default**; operators who only use high ports can remove it
   with a drop-in.
6. Open questions 1, 5, 7 and 9 in section 10 are resolved by the above.

## Summary

`nfsync proxy` is a new subcommand of the same static binary. It runs as its own unprivileged
systemd unit (`nfsync-proxy.service`) and forwards TCP connections for the manifest's `proxy`
stanza. The agent (`nfsync run`) is still the only component that fetches and verifies
manifests. After it has applied nftables, it writes the verified proxy config and the list
contents to a root-owned handoff directory. The proxy picks the file up and applies it in place,
without a restart. It reports the result back through a status file that the proxy owns. The
proxy keeps serving its last config while the agent is down. It enforces list expiry, staleness
and revocation itself. It never serves before it has a config from the agent in the current
boot. Binary upgrades hand the listening sockets to the new process; the old one drains.

## 1. Context and the decision

### 1.1 What proxy mode is today

Proxy mode (`mode: "proxy"`, decision D18) runs the nftables filter exactly as in filter mode.
On top of it, an HAProxy applier renders `haproxy.cfg` and ACL files from the manifest's `proxy`
stanza (`internal/apply/haproxy/render.go:80-200`). It validates them with `haproxy -c`
(`internal/apply/haproxy/applier.go:248-256`), swaps a `current` symlink, runs
`systemctl reload-or-restart haproxy`, and dials every listener
(`internal/apply/haproxy/applier.go:305-330`). If HAProxy fails after the nftables change, both
are rolled back (`internal/reconcile/proxy.go:1-31`; `docs/proxy-mode.md:311-327`).

Clients are filtered by nftables when the NLB preserves the client IP ("option A"). When the
client IP arrives only in a PROXY protocol header ("option B", `accept_proxy: true`), HAProxy
enforces the listener's `allow`/`deny` lists with `tcp-request session reject`
(`render.go:129-143`). In that case there is no revocation and no `max_staleness`/`on_failure`
(`docs/proxy-mode.md:259-262`; `docs/aws-nlb-proxy.md`, Option B table).

### 1.2 Why replace HAProxy

| Problem today | Where it is documented |
|---|---|
| Option B listeners have no revocation of established connections, and `max_staleness`/`on_failure` do not apply. A client removed from an allow list stays connected until it disconnects. | `docs/proxy-mode.md:259-262` |
| With PROXY v2 on an NLB target group, the NLB also sends the header to the `/healthz` port. The agent answers `400` and every target turns unhealthy. The workaround (a TCP check on the traffic port) loses the "config applied" guarantee. | `docs/aws-nlb-proxy.md:222-246`; README.md:234-239 |
| No DNS re-resolution: an RDS failover needs a manual reload. | `docs/aws-nlb-proxy.md:1065-1066` |
| No connection logs from the proxy tier. | `docs/aws-nlb-proxy.md:1060` |
| Every list change is a full HAProxy reload, with old workers kept until their connections end. | `docs/proxy-mode.md:259-260`, `docs/aws-nlb-proxy.md` "Changing the config" |
| The agent (root, `CAP_NET_ADMIN`) runs `haproxy -c` on generated files. Root-owned directory checks and name re-checks exist only to stop config injection (`lua-load`, `external-check command`). | `render.go:202-239`; D24; `internal/apply/haproxy/securedir.go` |
| External version matrix: HAProxy 2.4+ (EL8 ships 1.8), SELinux `haproxy_connect_any`, distribution units that ignore `CONFIG` after a reload, `conf.d` merging on AL2023, start-limit loops. | `docs/proxy-mode.md:69-120`; `docs/aws-nlb-proxy.md:686-705` |
| Reload results are asynchronous: a master that fails to load a config that passed `haproxy -c` keeps the old workers unnoticed. | `docs/proxy-mode.md:329-332`; D18 "Open" |
| Two systems to package, pin, version-lock and patch in the AMI. | `packaging/packer/scripts/install.sh:19-26` |

The data path nfsync needs is small: TCP passthrough, PROXY v1/v2 in, PROXY v2 out, a TCP
connect health check, three balancing algorithms, three timeouts and source address lists.
`render.go` uses nothing else (see the inventory in section 2). Owning this path lets list
enforcement, revocation, staleness, health and logging follow the same rules as the nftables
path.

### 1.3 What we lose, and how each loss is mitigated

| Loss | Risk | Mitigation |
|---|---|---|
| A proxy hardened by twenty years of internet exposure. | **High.** New internet-facing parsing and connection-handling code is the main risk of this change. | The internet-facing surface is small: the PROXY header parser and a byte copy. Strict parser with hard limits (section 7). Continuous fuzzing, plus differential fuzzing against a second implementation. The process is unprivileged and sandboxed and cannot reach the agent's credentials or nftables. Section 8 defines acceptance gates. |
| HAProxy's efficiency: a C event loop, a few KiB per idle connection. | **Medium.** Go uses two goroutines per connection. Idle memory per connection is several times higher (section 4.5). | Load test against HAProxy before removal, with hard pass criteria (section 8.4). Two copy engines are benchmarked (section 4.3). Sizing guidance is updated from measurements, not estimates. |
| Master-worker hitless reloads, refined over many releases. | Medium. | Config changes no longer need a process change at all (in-place swap). Binary upgrades hand the listening sockets to the new process, which keeps every port open (section 5.3). |
| CVE response by the distribution's HAProxy package. | Medium. The project now owns security fixes in the data path, including Go standard library CVEs in `net`. | Release process: track Go security releases and rebuild within the SECURITY.md response window. The SECURITY.md scope gains the proxy (it excludes HAProxy today, `SECURITY.md:36`). |
| Operator familiarity and tooling: stats socket, `show sess`, HAProxy log formats, `-n maxconn` tuning in unit drop-ins. | Low. nfsync never exposed these (`docs/aws-nlb-proxy.md:1058-1059`), but some operators may rely on local drop-ins. | `/status` with per-listener counts, Prometheus metrics, one structured event per connection. Release notes list what disappears. |
| A path to HTTP mode, TLS termination and L7 rules "for free". | Low. These were never offered (`internal/config/proxy.go:167-170`). | Out of scope. If they are ever needed, they need a new design anyway. |
| Process crash isolation: a crashed HAProxy worker is respawned by its master. | Medium. A crash of `nfsync proxy` drops every proxied connection on the host. HAProxy's worker crash does the same, so this is no worse in kind, but new code crashes more often. | Per-connection `recover`. No shared mutable state on the data path apart from atomics and immutable snapshots. `Restart=always` with `RestartSec=1s`. Fuzz and race tests in CI. |

### 1.4 Scope

In scope: everything the current `proxy` stanza can express, plus revocation, staleness, DNS
re-resolution, connection logging and a PROXY-aware health endpoint.

Out of scope:

- **TLS termination and HTTP mode.** Listeners stay byte-stream passthrough. `mode: "http"` is
  still rejected (`internal/config/proxy.go:167-168`).
- **UDP** was out of scope at first, for three reasons: (1) UDP needs per-flow session tracking,
  affinity and idle expiry in userspace, a different design from a TCP stream copier; (2) with
  client IP preservation, nftables already filters UDP on the target hosts, and nftables DNAT
  (`numgen`/`jhash`) keeps per-packet filtering and revocation in the kernel; (3) the NLB's
  PROXY v2 support is for TCP target groups, so option B does not exist for UDP. It was added
  later (decision D28, section 4.7): the event loops made (1) cheap, the backend manager's
  health checks, DNS and balancing apply unchanged, and DNAT would need the agent to know server
  health, which only the proxy has.

## 2. Feature inventory

### 2.1 HAProxy features nfsync uses today, and their replacements

Derived from `internal/apply/haproxy/render.go`, `applier.go`, the systemd drop-ins and the docs.

| # | HAProxy feature (where) | Built-in proxy |
|---|---|---|
| 1 | `mode tcp` (render.go:95) | The only mode. Byte-stream copy, TLS passes through untouched. |
| 2 | `bind *:<port>`, `bind <addr>:<port>`, `bind :::<port> v4v6` (render.go:123-124, 287-309) | `net.ListenConfig`. No `address`: `tcp4` on `0.0.0.0` (same as `*` today). `"::"`: dual-stack `tcp` socket (`IPV6_V6ONLY=0`). Other addresses as given. Same validation (`internal/config/proxy.go:175-197`). |
| 3 | `accept-proxy` (render.go:125-127) | PROXY v1 and v2 parser (section 2.2). Required on every connection of an `accept_proxy` listener. |
| 4 | `acl ... src -f lists/<name>.acl` + `tcp-request session reject` (render.go:136-143, 273-285) | In-memory immutable interval sets per listener (deny union, allow union), swapped atomically. Same order: deny, then allow if any allow list exists. Evaluated on the PROXY source address, or on the TCP peer without `accept_proxy`. The client is rejected **before** a backend connection is opened, as today. **New:** per-entry expiry enforced by the proxy itself; revocation (section 5.2); staleness (section 6). |
| 5 | `default_backend` (render.go:144) | Listener → backend reference. |
| 6 | `balance roundrobin\|leastconn\|source` (render.go:158-162) | Section 2.4. |
| 7 | `default-server check inter <i> fall <f> rise <r>` (render.go:168-179) | TCP connect checks, same defaults (2 s, 3, 2; `internal/config/proxy.go:14-22`). Section 2.5. |
| 8 | `send-proxy-v2` (render.go:180-181) | PROXY v2 header written before any client byte. Section 2.3. |
| 9 | `check-send-proxy` (render.go:182-184) | Health check connections send a v2 `LOCAL` header when `send_proxy_v2` is set. |
| 10 | `server <name> <host:port>`, DNS resolved once at load; an unresolvable name fails `haproxy -c` and rejects the manifest (render.go:189-195; `docs/proxy-mode.md:224`) | Resolved by the proxy and **re-resolved periodically**. An unresolvable name marks that server down and is reported; it no longer rejects the manifest. Section 2.7. Behaviour change. |
| 11 | `timeout connect/client/server` (render.go:101-103) | Same fields and defaults, defined precisely in section 2.6. |
| 12 | Implicit HAProxy default `retries 3` (same server, no redispatch) | Up to 3 attempts, each to a different eligible server when one exists. Behaviour change, documented. |
| 13 | Implicit `maxconn` derived from `ulimit -n`; no per-frontend limit (`docs/aws-nlb-proxy.md:848-856`) | Explicit global limit (local) and optional per-listener limit (manifest). At the limit the listener stops accepting. Section 2.8. |
| 14 | `default-path config` so staged copies validate against their own ACL files (render.go:92) | Not needed. There are no config files with relative paths. |
| 15 | `haproxy -c -f` before anything changes (applier.go:248-256) | The agent validates the stanza in-process with the same code (`config.validateProxy`, `internal/config/proxy.go:73`) and compiles the handoff document. The proxy validates again on load (defence in depth). |
| 16 | Symlink swap + `reload_command` + rollback of `current` (applier.go:140-200) | Atomic file rename into the handoff directory; the proxy swaps its in-memory snapshot. Section 3.2. |
| 17 | Post-reload listener check by dialing each listener (applier.go:305-330; render.go:62-70) | The proxy reports per-listener bind results in its acknowledgement. The dial existed because a reload is asynchronous and can silently keep the old config. The acknowledgement carries the applied hash, so that failure mode is gone. Section 3.2. |
| 18 | Graceful reload: old workers keep established connections (`docs/aws-nlb-proxy.md`, "Changing the config") | Config changes never restart anything. Existing connections keep their server. Section 5.2. |
| 19 | `/healthz` 200 only when HAProxy serves the agent's config (`internal/report/report.go:250-277`) | Kept on the agent. **New:** the proxy serves its own `/healthz` and accepts an optional PROXY header there. Section 2.9. |
| 20 | No logging rendered (`docs/aws-nlb-proxy.md:1060`) | One structured JSON event per connection, rate-limited. Section 3.8. |
| 21 | HAProxy process limits from its unit (`LimitNOFILE`, `packaging/packer/files/haproxy-ami.conf:12-15`) | `nfsync-proxy.service` sets them. Section 3.5. |
| 22 | SELinux `haproxy_connect_any` (`docs/proxy-mode.md:117-120`) | Not needed. The proxy runs as `unconfined_service_t` like the agent. A dedicated SELinux policy is an open question. |
| 23 | HAProxy's own slowloris and timeout handling | Section 2.10. |

### 2.2 PROXY protocol parsing (incoming)

Reference: the PROXY protocol specification (v1 text, v2 binary). The parser is a standalone
package (`internal/proxy/proxyproto`) with no I/O. It takes bytes and returns a header, "need N
more bytes", or an error.

- **Detection.** First bytes `PROXY ` → v1. The 12-byte signature `\r\n\r\n\x00\r\nQUIT\n` → v2.
  Anything else → reject. There is no "optional" mode on data listeners: `accept_proxy` means
  required, as today (`docs/proxy-mode.md:216`).
- **Header deadline.** The whole header must arrive within `timeouts.proxy_header` (new, default
  `3s`). This is an absolute deadline from accept, not an inactivity timer, so trickling bytes
  does not extend it.
- **v1.** At most 107 bytes including CRLF (the specification's stated maximum; IPv6 written with an embedded
  IPv4 part could be longer and is rejected as `too_long`). Grammar enforced exactly:
  single spaces; `TCP4` with dotted-quad addresses, `TCP6` with IPv6 addresses (`netip.ParseAddr`,
  no zones); ports decimal 0-65535 without sign or leading zeros; `UNKNOWN` accepted and treated
  like v2 `LOCAL`. No CR or LF elsewhere. The proxy never reads more than `Parse` asks for (first 16 bytes, enough to tell v1 from v2), so
  no read ever passes the end of a v2 header. A v1 line is then read up to its CRLF. Bytes after
  the CRLF are client payload. They are kept and written to the backend before the copy starts
  (after the outgoing PROXY header, if any).
- **v2.** Read exactly 16 bytes, then exactly `len` more. Nothing beyond the header is ever read.
  - Version must be 2. Command `PROXY` (0x1) or `LOCAL` (0x0); others reject.
  - Family/transport: `TCP over IPv4` (0x11) and `TCP over IPv6` (0x21) for `PROXY`;
    `UNSPEC` (0x00) for `LOCAL`. UDP and UNIX families reject.
  - `len` ≤ **2048** bytes (constant `MaxV2Len`), and at least the address block size for the
    family (12 or 36). The AWS NLB sends at most the addresses plus a VPC endpoint TLV, well under
    this.
  - TLVs after the address block are walked for well-formedness: each needs 3 header bytes, and
    its length must stay within `len`, or the header is rejected. Known types are recorded:
    `PP2_TYPE_AWS` (0xEA, subtype 0x01 VPC endpoint ID) goes into the connection event.
    `PP2_TYPE_CRC32C` (0x03) is verified when present (stdlib `hash/crc32`, Castagnoli); a
    mismatch rejects. `PP2_TYPE_NOOP` is skipped. Unknown types are ignored. At most 32 TLVs.
- **Addresses.** The source and destination are normalised with `Unmap()`, so a v4-mapped IPv6 source matches
  IPv4 list entries. With `LOCAL`/`UNKNOWN` the client address is the TCP peer (in practice an
  NLB node, typically the NLB's own health checks on the traffic port). It is evaluated against
  the lists like any other address and logged with `proxy_header: "local"`.
- **Errors.** Every rejection closes the connection without writing anything. It counts in
  `nfsync_proxy_header_errors_total{listener,reason}` and logs a rate-limited event. Reasons are
  a fixed set: `timeout`, `bad_signature`, `bad_v1`, `bad_version`, `bad_command`,
  `bad_family`, `too_long`, `bad_tlv`, `crc_mismatch`, `eof`.

### 2.3 PROXY protocol v2 to backends

When `send_proxy_v2` is set, the proxy writes one v2 header immediately after the backend connect
succeeds, before any client bytes:

- Command `PROXY`. The source is the client address (from the incoming header, or the TCP peer).
  The destination is the incoming header's destination, or the listener socket's local address.
- If the source and destination families differ, both are encoded as IPv6, with v4-mapped
  addresses where needed.
- No TLVs, as with HAProxy's `send-proxy-v2` without `proxy-v2-options`. Forwarding the AWS VPC
  endpoint TLV is an open question.
- Health checks to such a backend send a v2 `LOCAL` header (`UNSPEC`, no addresses) after
  connecting.

### 2.4 Balancing

All algorithms choose among **eligible** servers: up by health check (or checks disabled),
resolved, and not marked failed by the current attempt. If no server is eligible, the client
connection is closed at once (event verdict `no_server`). HAProxy instead waits in its queue up
to `timeout connect`. Failing fast gives the client a clear signal, and the NLB's other targets
are no better off.

| `balance` | Built-in behaviour | Difference from HAProxy |
|---|---|---|
| `roundrobin` (default) | Atomic counter modulo the eligible server list. No weights (the schema has none). | Equivalent for unweighted servers. |
| `leastconn` | Fewest active connections (per-server atomic counter). Ties are broken round-robin. | Equivalent. |
| `source` | Rendezvous (highest random weight) hashing of the client address (the PROXY source when `accept_proxy` is set) over the eligible servers, using a fixed-key 64-bit hash. | HAProxy's default `hash-type map-based` remaps most clients when any server changes state. Rendezvous hashing moves only the clients of the server that changed. Assignments differ from HAProxy's, so after the cutover every client may land on a different server once. Documented in the changelog. |

Connect attempts: up to 3 per client connection, each bounded by `timeouts.connect`, each to a
different eligible server while untried ones remain. A refused or timed-out attempt is counted
(`nfsync_proxy_backend_connect_errors_total{backend,server,reason}`). It does not change health
state, which only checks change. This avoids flapping on one client's bad luck.

### 2.5 Health checks

- Type: TCP connect, plus the v2 `LOCAL` header when `send_proxy_v2` is set, then close. Nothing
  more (as today).
- `interval` (default 2 s) with ±10 % jitter, and start times spread over the first interval, so
  a large backend list does not check in bursts.
- Check timeout: `min(interval, timeouts.connect)`.
- `fall` consecutive failures mark a server down; `rise` consecutive successes mark it up.
- Initial state of a new server: **up**, but a single failed check marks it down (so `fall`
  applies only to a server that has passed at least one check). This is close to HAProxy's
  default start-up behaviour and avoids sending traffic nowhere for `rise × interval` after a
  boot.
- State carries over across config updates for every server whose identity is unchanged (a
  restart starts fresh). Identity is (backend name, server name, resolved address, `send_proxy_v2`). A
  changed address starts fresh.
- Checks are deduplicated by (address, `send_proxy_v2`) across backends.
- `enabled: false`: always eligible (connect errors still fail over, section 2.4).
- Server up/down transitions log an event (`proxy_server_state`) and update
  `nfsync_proxy_server_up{backend,server}`.

### 2.6 Timeouts

| Field | Default | Definition |
|---|---|---|
| `timeouts.connect` (unchanged) | `5s` | Per backend connect attempt (TCP handshake, plus the outgoing PROXY header write). |
| `timeouts.client` (unchanged) | `10m` | Inactivity on the client side: no byte read from the client **and** no byte moved in either direction on this connection for this long. |
| `timeouts.server` (unchanged) | `10m` | The same for the server side. |
| `timeouts.proxy_header` (**new**) | `3s` | Absolute deadline from accept until the complete PROXY header has been read (`accept_proxy` listeners only). |

The "either direction" rule keeps a long one-way transfer (for example a database dump to the
client) alive while the client sends nothing. That is the practical behaviour operators get
from HAProxy in TCP mode. Section 4.4 shows how this works with splice. TCP keepalive probes do
not count as activity. The NLB idle timeout (350 s by default) is still usually shorter than
these defaults; `docs/aws-nlb-proxy.md` already covers this.

### 2.7 Backend DNS resolution

- Go's pure resolver (`CGO_ENABLED=0`): `/etc/hosts`, then `/etc/resolv.conf` nameservers
  (systemd-resolved's stub works). Each lookup has a 5 s timeout.
- Resolved at load, then every `proxy.resolve_interval` (**new** stanza field, default `30s`,
  minimum `1s`). Go's resolver does not expose TTLs; a fixed interval is simple and predictable.
- When a name has several addresses, the first in Go's RFC 6724 order is used, as one server.
  This matches HAProxy's load-time resolution closely enough. Using every address is an open
  question.
- On failure the last good address is kept and the error is reported (`/status`,
  `nfsync_proxy_dns_errors_total{backend,server}`). A name that has never resolved makes the
  server ineligible.
- An address change affects new connections only. Existing connections stay on the old
  address. Health state for the server restarts.
- This fixes the RDS-failover limitation (`docs/aws-nlb-proxy.md:1065-1066`). It also removes
  the boot problem "backend DNS not ready → proxy config can't be applied"
  (`docs/proxy-mode.md:322`).

### 2.8 Connection limits

- **Global** `proxy.max_connections` (local agent config, passed in the handoff). Default `0`
  means automatic: `(RLIMIT_NOFILE − 1024) / fds_per_conn`, where `fds_per_conn` is 6 with the
  splice engine (2 sockets + 2 pipes) and 2 with the buffered engine (section 4.3). With
  `LimitNOFILE=1048576` that is about 174k or 523k.
- **Per listener** `max_connections` (**new**, optional manifest field, default unlimited).
- Connections count from accept until both sockets are closed, including the PROXY-header phase.
- **At the limit** the listener stops calling `Accept` until a slot frees. New connections wait
  in the kernel accept queue (backlog = `net.core.somaxconn`). When the queue is full, SYNs are
  dropped or answered with syncookies. This is HAProxy's behaviour at `maxconn`. Accept-and-close
  would turn a load spike into a reset storm. Each limit hit counts in
  `nfsync_proxy_limit_reached_total{listener,scope}` and logs a rate-limited event.
- Accept errors such as `EMFILE` back off with an exponential delay from 5 ms to 1 s, as
  `net/http` does.

### 2.9 Health endpoint and the NLB PROXY header problem

Today the NLB's health checks to `/healthz` carry a PROXY v2 `LOCAL` header when the target group
has PROXY v2 enabled. The agent's `net/http` server answers `400`
(`docs/aws-nlb-proxy.md:222-246`).

**The built-in proxy fixes this.** The proxy serves its own HTTP endpoint on `--listen` (default
`127.0.0.1:9181`; `0.0.0.0:9181` for an NLB): `/healthz`, `/status`, `/metrics`, GET/HEAD only,
with the agent's D24 server limits. Its listener wraps `Accept`: if the first bytes are a v1 or
v2 PROXY signature, the header is parsed with the same parser and discarded. Otherwise the bytes
go to the HTTP server unchanged. The PROXY header is optional on this port, and its addresses
are ignored, so forged headers gain nothing.

The proxy's `/healthz` is `200` when it serves a config that the agent handed over **in this
boot** and every listener of that config is bound. Otherwise it is `503`. The handoff directory
is on tmpfs (`/run`), and the agent writes it only after nftables is enforced. So `200` still
means "this host enforces a config and proxies it", the spec 14 guarantee. Staleness does not
make it unhealthy (spec 6, "Health semantics").

Consequences:

- The NLB health check moves to the proxy's port (9181) for both client IP modes. The Terraform
  module's `on_traffic_port` workaround and its PROXY v2 `check` block
  (`deploy/terraform/modules/nfsync-proxy/main.tf:211-215`) are no longer needed.
- NLB health no longer depends on the agent process. An agent restart or upgrade does not count
  toward unhealthy thresholds, and the NLB does not terminate connections because the agent is
  down (`docs/aws-nlb-proxy.md:1016-1026`).
- The agent's `/healthz` keeps its meaning (configured and the proxy has acknowledged the current
  config), for operators and `nfsync healthcheck`.

### 2.10 Slowloris and resource exhaustion

- **Slow or missing PROXY header:** the absolute `timeouts.proxy_header` deadline and the size
  limit (section 7.2). nftables on `accept_proxy` ports admits only the load balancer, which
  writes the header at once, so only a host inside the LB subnets could even try.
- **Idle connections after the header:** idle timeouts and connection limits, the same exposure
  as HAProxy with today's settings, plus the NLB's own idle timeout.
- **Denied clients:** closed right after the header, with no backend connect and no buffers.
  Their log events are rate-limited.
- **Slow readers pinning memory:** kernel socket buffers (bounded by `tcp_wmem`/`tcp_mem`) plus
  at most one pipe or one 32 KiB buffer per direction; the unit's `MemoryMax` bounds the rest
  (section 4.5).
- **Connection floods:** the global limit stops accepting; excess connections queue in the
  kernel and syncookies take over. The NLB and nftables are in front.

### 2.11 Manifest and agent config changes

Manifest `proxy` stanza. Every existing field keeps its name and type, so existing manifests
stay valid.

| Field | Change | Migration note |
|---|---|---|
| `listeners[].name`, `port`, `address`, `mode`, `backend` | None. | |
| `listeners[].accept_proxy` | None in syntax. The header must now arrive within `timeouts.proxy_header` (3 s). | NLBs send it immediately. Custom upstreams that delay the header must be fixed or get a larger timeout. |
| `listeners[].allow`, `deny` | Same evaluation. **New:** revocation on list changes, kernel-like expiry, staleness. | A list change can now close established connections of option B clients (default `drop_established: true`, as for policies). Set `revocation.drop_established: false` on the listener to keep the old behaviour. |
| `listeners[].max_staleness`, `on_failure`, `revocation` | **New**, optional, same syntax and semantics as on policies (`internal/config/types.go:457-473`). Valid only on listeners with lists. `revocation.methods` is rejected on listeners (the proxy closes sockets itself). | Off by default (no `max_staleness`), so nothing changes until set. |
| `listeners[].max_connections` | **New**, optional. | |
| `backends[].servers[].address` | DNS names are re-resolved. An unresolvable name no longer rejects the manifest. | A typo in a host name now shows up as a down server with `last_error` in `/status`, not as a rejected manifest. `nfsync validate` keeps checking syntax. CI can add `--resolve` (new flag) to fail on unresolvable names. |
| `backends[].balance` | `source` uses rendezvous hashing. | One-time reshuffle of client→server affinity at cutover. |
| `backends[].health_check` | Same fields and defaults. Initial state as in section 2.5. | |
| `timeouts.client`, `server` | Defined as in section 2.6. | |
| `timeouts.proxy_header` | **New**, default `3s`. | |
| `resolve_interval` | **New**, default `30s`. | |

Agents before 0.3.0 decode manifests strictly (`internal/config/strict.go:414`), so they reject
the new fields. This applies to filter-mode agents too, because they decode the stanza before
ignoring it. **Do not use the new fields until every agent that reads that manifest runs 0.3.0
or later.**

Agent config `proxy` block (local):

| Setting | Change |
|---|---|
| `proxy.haproxy_bin`, `proxy.reload_command`, `proxy.config_dir` (and `--proxy-haproxy-bin`, `--proxy-reload-command`, `--proxy-config-dir`, `NFSYNC_PROXY_HAPROXY_BIN`, `NFSYNC_PROXY_RELOAD_COMMAND`, `NFSYNC_PROXY_CONFIG_DIR`) | **Removed.** Rejected from 0.3.0 with an error that says HAProxy is gone (decision 1). |
| `proxy.check_timeout` | Kept. Now: how long the agent waits for the proxy's acknowledgement (default `10s`). |
| `proxy.handoff_dir` | **New**, default `/run/nfsync/proxy`. |
| `proxy.status_dir` | **New**, default `/run/nfsync-proxy` (written by the proxy, read by the agent). |
| `proxy.max_connections` | **New**, default `0` (automatic, section 2.8). |
| `proxy.log_connections` | **New**: `all` (default), `denied` or `none`. |
| `proxy.log_rate` | **New**: maximum connection events per second, default `1000`. |
| `revocation.methods` | Gains `proxy` (default included). Leaving it out forbids the proxy to close established connections, whatever the manifest says (remote can only narrow, D14). |

`allow_fail_open` applies to listeners as it does to policies. It is passed to the proxy in the
handoff.

### 2.12 Features beyond HAProxy parity (added after the load test, D28)

The HAProxy config nfsync rendered used none of these; they were added once the event-loop engine
(section 4.6) had made the data path's costs equal to HAProxy's, to close the common gaps with a
hand-written HAProxy setup. Every new handoff field is omitted when unused, so a config that uses
none of them stays readable by a proxy that predates them (the handoff decoder rejects unknown
fields).

- **Weights, backups, slow start** (`internal/proxy/backend`). roundrobin is smooth weighted
  round robin (nginx's algorithm, per-backend mutex, no allocation); leastconn compares active
  connections divided by weight; source uses weighted rendezvous hashing, so a weight change moves
  only a proportional share of clients. Backup servers serve only while no other server is
  eligible. Slow start ramps a recovered server's effective weight from about 5 % to 100 %
  (not for source, whose clients would move twice).
- **Per-server `max_connections` and the backend queue.** HAProxy's model: a full server is
  skipped; when every eligible server is full, connections queue FIFO per backend for up to
  `timeouts.queue`, a released slot goes straight to the head of the queue (its active count
  never drops, so a new arrival cannot overtake), and arrivals queue behind waiters. The event
  loops wait without blocking (`Dialing.Wait` calls back through the loop's inbox; the waiter is
  embedded in the connection, no allocation). This also answers the source-port finding of
  section 8.4.1: a bound on concurrent connections per server address keeps the kernel's port
  search cheap.
- **Health check types.** `tcp` with optional send/expect (banner and request/response checks),
  `http` (status line only, no `net/http`), `udp`, a `port` override and TLS (unverified: the
  check tests liveness). Servers share a probe only when every probe parameter is equal.
- **Drain.** `nfsync proxy server drain|ready` through a control socket in the status directory
  (section 3.7), kept across upgrades in the backend state handoff, not across restarts.
- **Routing by SNI** (`internal/proxy/tlshello`). The loop reads the ClientHello into a pooled
  16 KiB buffer (no allocation per connection), parses it without copying (fuzzed), matches the
  routes in order, and sends the bytes to the server after the PROXY header, as part of the
  connect. Non-TLS bytes, a ClientHello without SNI and silence until `timeouts.client_hello` go
  to the default backend, so server-speaks-first protocols still work on such a listener.
- **Per-client limits** (`internal/proxy/clientlimit`): concurrent connections and new
  connections per period per client (IPv6: /64), in a 64-way sharded table bounded at 2^20
  clients per listener that fails open when full (so distinct-source floods cannot lock out
  legitimate clients); a sliding-window counter of accepted connections, at most 2x the rate in
  the worst-case window. Checked after the PROXY header, before the backend is chosen.
- **UDP** (section 4.7).

## 3. Architecture

### 3.1 Processes and data flow

```
                 ┌─────────────────────────── proxy host ───────────────────────────────┐
                 │                                                                       │
 source (S3,  ──►│ nfsync run  (root, CAP_NET_ADMIN only)                                │
 HTTPS, Consul)  │   fetch → verify signature/hashes → validate → nftables apply         │
                 │   → write /run/nfsync/proxy/{config,freshness}.json (atomic rename)    │
                 │   ← read  /run/nfsync-proxy/status.json (ack, heartbeat)               │
                 │   :9180 /healthz /status /metrics (agent)                              │
                 │                                                                       │
 clients ─► NLB ─┼─► nftables ─► nfsync proxy (user nfsync-proxy, CAP_NET_BIND_SERVICE)   ├─► backends
                 │               listeners from config.json; PROXY in/out; lists;          │
                 │               health checks; DNS; events → journald                    │
                 │               :9181 /healthz /status /metrics (proxy, PROXY-tolerant)   │
                 └───────────────────────────────────────────────────────────────────────┘
```

- The agent never accepts client traffic and never opens a backend connection.
- The proxy never fetches, verifies or decides policy. It enforces exactly what the agent handed
  over, plus time-based rules (expiry, staleness) whose inputs are in the handoff.
- Neither process sends signals to the other. They share two directories, each written by
  exactly one side.

### 3.2 The agent → proxy handoff

**Mechanism: atomically renamed files in a root-owned directory on tmpfs, watched with inotify,
with a poll fallback.** Alternatives considered:

| Option | For | Against |
|---|---|---|
| **File in `/run`, written by the agent (chosen)** | Survives restarts of either side. The proxy can restart or upgrade while the agent is down and still serve the last config. No connection state. Trust is file ownership, which `securedir.go` already checks. tmpfs makes "config from this boot" automatic. | Needs a separate acknowledgement channel (the proxy's status file). The watch uses `syscall.InotifyInit1`, which the standard library provides on Linux, so no new dependency. |
| Unix socket, agent pushes to proxy | Synchronous acknowledgement. | A proxy restarted while the agent is down has nothing to serve, which violates "keep the last good config". It would need its own persisted copy, which is the file again. |
| Unix socket, proxy pulls from agent | Same as above. | The proxy would depend on agent uptime at its own start. |
| systemd `LoadCredential=` | systemd-managed. | Read only at service start, so every config change needs a restart. Rejected. |

**Files written by the agent** (directory `proxy.handoff_dir`, default `/run/nfsync/proxy`,
`root:nfsync-proxy`, mode `2750`; files `0640`):

- `config.json`: everything the proxy enforces. It is deterministic, with no timestamps, so an
  unchanged stanza and unchanged lists give byte-identical output and a restart of the agent is a
  no-op, as for `haproxy.cfg` today (`render.go:72-76`). Content:
  `format` (1), `manifest_version`, `manifest_sha256`, `section_sha256`, `local` (trusted local
  settings: `allow_fail_open`, proxy revocation allowed, `max_connections`, `log_connections`,
  `log_rate`), `proxy` (the stanza with defaults filled in), and `lists` (for each list a
  listener uses: normalised IPv4 and IPv6 prefixes, each with an optional expiry time).
- `freshness.json`: rewritten on every pass. `staleness_reference` (the time staleness counts
  from: last source contact, or the enforced manifest's `expires` under the D23(a) freeze rule)
  and `written_at`. It is kept apart so that the frequently changing part never changes
  `config.json`'s hash.

Write protocol (agent): write `.tmp-<random>` in the same directory with `O_EXCL`, mode `0640`,
`fsync`, `rename(2)` over the target. The setgid directory gives the file group `nfsync-proxy`
without `CAP_CHOWN`, which the agent does not have.

**File written by the proxy** (`proxy.status_dir`, default `/run/nfsync-proxy`, the proxy
unit's `RuntimeDirectory`, mode `0755`, file `0644`). The mode must be world-readable: the agent
runs as uid 0 but without `CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH`, so it cannot read a `0700`
directory owned by another user. The file holds nothing sensitive.

- `status.json`: `pid`, `started_at`, `heartbeat_at` (every 2 s), `config_hash` (sha256 of the
  `config.json` bytes last applied), `result` (`applied` / `rejected`), `error`, `listeners`
  (name, bound, error), and the binary `version`.

**Ordering within one agent enforce** (replaces `internal/reconcile/proxy.go:1-31`):

1. Render and validate nftables (unchanged).
2. Validate the proxy stanza and compile `config.json` in memory. An error rejects the manifest
   before anything changes (as `haproxy -c` does today).
3. Apply nftables (unchanged).
4. If the bytes differ from the current `config.json`: write and rename it, then wait up to
   `proxy.check_timeout` for `status.json` to show this hash.
   - `applied` with every listener bound → success.
   - `rejected`, or a listener not bound → **roll back** with the existing machinery (D18): the
     previous nftables ruleset and the previous `config.json` are restored, and the manifest is
     remembered as rejected. Same semantics as a failed reload today.
   - **The proxy is not running** (no `status.json`, or `heartbeat_at` older than 10 s) → no
     rollback. The file stays in place for the proxy to pick up. `/status` shows
     `proxy.applied: false` with "proxy not running", and the agent's `/healthz` is 503. A
     stopped proxy must not turn every new manifest into a rollback.
   - Timeout with a live heartbeat → treated as `rejected` (rollback), with the error "proxy did
     not acknowledge within check_timeout".
5. Write `freshness.json` on every pass, whether or not anything changed.

The agent-side code stays behind the existing `reconcile.ProxyApplier` interface
(`internal/reconcile/proxy.go:44-58`): `CurrentHash` (hash of `config.json`), `Validate`
(in-process), `Apply` (write + wait). `restoreProxy` and the rollback paths
(`internal/reconcile/rollback.go`) keep working unchanged.

**The proxy side:**

- An inotify watch on the handoff directory (`IN_MOVED_TO`, `IN_CLOSE_WRITE`) plus a poll every
  5 s (`stat`: inode, size, mtime) in case inotify misses an event or the directory is
  recreated.
- On a change: open with `O_NOFOLLOW`, check that it is a regular file owned by root and not
  writable by group or others, and that the directory chain passes the D24 check (moved from
  `internal/apply/haproxy/securedir.go` into a shared package). Limit the read to 256 MiB (the
  list size limit, D23). Decode strictly (unknown fields are an error). Run the same stanza
  validation as the agent. Build the new runtime snapshot (section 5.2). Report the result in
  `status.json`.
- A rejected file never replaces a working config. The proxy keeps serving the previous snapshot.
- **No config, no service.** Without a valid `config.json` the proxy binds no data listeners
  and its `/healthz` is 503. It never falls back to a built-in or cached-on-disk config.

### 3.3 Trust boundary

| Party | Trusted for | Can do if compromised |
|---|---|---|
| Signed manifest (remote) | Policy content, as today (D25: the signing key is a fleet-wide firewall key outside the safe list). | Same as today. |
| Agent (root, `CAP_NET_ADMIN`) | Verifying manifests, nftables, writing the handoff. | Everything, as today. |
| Handoff directory (root-owned) | Integrity of what the proxy enforces. Only root can write it. The proxy refuses it if any component is group- or world-writable or not root-owned. | n/a. Anyone who can write it is root already. |
| Proxy (`nfsync-proxy`, `CAP_NET_BIND_SERVICE`) | Forwarding bytes and enforcing the lists for accepted connections. | Read the handoff (lists it already enforces). Forward, drop or log traffic it proxies. Write a false `status.json`, which can make the agent report `applied` or trigger rollbacks. It **cannot** change nftables, read `agent.json` (`0700`, may hold source credentials), read `state_dir`, or write the handoff. |
| `status.json` read by the agent | Nothing beyond reporting and the rollback decision. | The agent treats it as untrusted input: 64 KiB read limit, strict decoding, free-text fields redacted and capped like other `/status` text (D24). |

The proxy does not re-verify manifest signatures. Doing so would need the trusted public keys
and the raw manifest. It would not raise the bar: the only party that can write the handoff is
root, and root can replace the binary anyway.

### 3.4 File layout

```
/usr/bin/nfsync                          one binary: run, proxy, and the CLI
/etc/nfsync/agent.json                   agent config (0600, dir 0700), unchanged
/var/lib/nfsync/                         agent state_dir, unchanged
/run/nfsync/proxy/            2750 root:nfsync-proxy   written by the agent
    config.json               0640
    freshness.json            0640
/run/nfsync-proxy/            0755 nfsync-proxy        written by the proxy (RuntimeDirectory)
    status.json               0644
/usr/lib/sysusers.d/nfsync-proxy.conf    creates the nfsync-proxy system user and group
/usr/lib/systemd/system/nfsync-proxy.service
/etc/systemd/system/nfsync.service.d/proxy.conf   (rewritten, see below)
```

`/etc/haproxy/nfsync` and every HAProxy file are gone.

### 3.5 systemd units (sketches)

`packaging/sysusers.d/nfsync-proxy.conf`:

```
u nfsync-proxy - "nfsync proxy" / /usr/sbin/nologin
```

A static system user, not `DynamicUser`. The handoff files are group-readable by
`nfsync-proxy`, and the agent needs a stable group name for the setgid directory. `DynamicUser`
gives a different uid on each start and needs a group the agent cannot name ahead of time.

`packaging/systemd/nfsync-proxy.service`:

```ini
[Unit]
Description=nfsync proxy (TCP forwarding for nfsync proxy mode)
Documentation=https://github.com/shadowdao/nfsync/blob/main/docs/proxy-mode.md
Wants=network-online.target
After=network-online.target
# Deliberately no Requires/BindsTo/PartOf on nfsync.service: proxied connections must
# survive agent restarts, upgrades and crashes.

[Service]
Type=notify
NotifyAccess=all
ExecStart=/usr/bin/nfsync proxy
Restart=always
RestartSec=1s
ExecReload=/usr/bin/nfsync proxy reload --pid $MAINPID --timeout 60s
KillSignal=SIGTERM
# stop grace + drain timeout (default 120s) + margin
TimeoutStopSec=180s
User=nfsync-proxy
Group=nfsync-proxy
RuntimeDirectory=nfsync-proxy
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
LimitNOFILE=1048576
TasksMax=4096
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectProc=invisible
ProcSubset=pid
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
SystemCallErrorNumber=EPERM
UMask=0022

[Install]
WantedBy=multi-user.target
```

Notes:

- `CAP_NET_BIND_SERVICE` is on by default. The manifest, not the host, decides listener ports,
  and a missing capability shows up only as a bind failure and a rollback when someone first
  publishes port 443. The capability only allows binding ports below 1024. Operators with only
  high ports can remove it with a drop-in (`AmbientCapabilities=` and
  `CapabilityBoundingSet=` empty). Decision 5.
- `GOMEMLIMIT` (and optionally `MemoryMax=`) is set per instance type by a drop-in from the AMI
  or the sizing guide, for example 75 % of RAM. It is deliberately not in the shipped unit.
- `ProtectProc=` and `ProcSubset=` need systemd 247 or later. Older systemd (EL8 ships 239)
  ignores them with a warning, and the rest of the sandbox still applies.
- `ProtectProc=invisible` hides other users' processes. The proxy needs only its own.
- No `AF_NETLINK`: the proxy does not enumerate interfaces. Binding a specific address does not
  need netlink.
- The AMI keeps `ConditionPathExists=/etc/nfsync/agent.json` (as
  `packaging/packer/files/require-config.conf` does for the agent units), so an image booted
  without config starts no proxy.

`packaging/systemd/nfsync.service.d/proxy.conf` (rewritten):

```ini
[Service]
ExecStartPre=+/usr/bin/install -d -m 0755 -o root -g root /run/nfsync
ExecStartPre=+/usr/bin/install -d -m 2750 -o root -g nfsync-proxy /run/nfsync/proxy
ReadWritePaths=-/run/nfsync/proxy
```

Not a `RuntimeDirectory` of `nfsync.service`: that would be removed when the agent stops, and
the proxy must keep its last config across agent stops.

The agent loses the `systemctl` reload path and every external command except the rollback
command. Its sandbox no longer has to allow anything for HAProxy
(`packaging/systemd/nfsync.service:26-30`).

### 3.6 Process-level proxy settings

The proxy needs these before it has a config, so they come from its command line or environment
(same flag > env precedence as the agent), not from the handoff:

| Flag | Env | Default |
|---|---|---|
| `--listen` | `NFSYNC_PROXY_LISTEN` | `127.0.0.1:9181` |
| `--handoff-dir` | `NFSYNC_PROXY_HANDOFF_DIR` | `/run/nfsync/proxy` |
| `--status-dir` | `NFSYNC_PROXY_STATUS_DIR` | `/run/nfsync-proxy` |
| `--drain-timeout` | `NFSYNC_PROXY_DRAIN_TIMEOUT` | `120s` |
| `--stop-grace` | `NFSYNC_PROXY_STOP_GRACE` | `0s` (time to report 503 while still accepting, before closing listeners on stop) |
| `--upgrade-drain-timeout` | `NFSYNC_PROXY_UPGRADE_DRAIN_TIMEOUT` | `1h` (how long the old process keeps its connections after an upgrade) |

Policy-related local settings (`allow_fail_open`, revocation, limits, logging) stay in
`agent.json`, the single trusted local config, and reach the proxy through `config.json`.

### 3.7 Logging and metrics

**Events.** JSON lines on stderr (journald) through `log/slog`'s JSON handler. They follow the
conventions of the agent's structured events planned for 0.2.0: `time`, `level`, `msg`, an
`event` field, snake_case keys, and no free text from the network without escaping. If 0.2.0's
event schema settles differently, the proxy follows it.

`event: "proxy_conn"`, one per connection, emitted at close (wrapped here for reading):

```json
{"time":"2026-12-09T10:15:02.113Z","level":"INFO","msg":"connection closed","event":"proxy_conn",
 "listener":"partner-api","client":"198.51.100.7:51544","peer":"10.20.0.5:31744",
 "proxy_header":"v2","aws_vpce":"vpce-0abc","verdict":"allow","reason":"",
 "backend":"api","server":"api-1","server_addr":"10.0.1.10:443","connect_ms":1.8,
 "bytes_in":5120,"bytes_out":880213,"duration_ms":61234,"close":"client_fin","manifest_version":143}
```

`client` is the PROXY source or the TCP peer; `peer` is the TCP peer (the NLB node with
`accept_proxy`). `proxy_header`: `v1`, `v2`, `local`, `none`. `verdict`: `allow`, `deny`,
`bad_header`, `no_server`, `connect_failed`, `fail_closed`. `reason` names the list for denies
(`deny:abuse`, `not_in_allow`, `stale_closed`). `close`: `client_fin`, `server_fin`,
`client_rst`, `server_rst`, `idle_timeout`, `revoked`, `drain`, `fail_closed`, `error`.
`bytes_in` is client→server. Backend fields are absent for denies.

Other events: `proxy_config` (applied or rejected, hash, version, listener changes),
`proxy_server_state` (up/down, reason), `proxy_revoke` (per list change: candidates, closed,
skipped over `max_kills`), `proxy_stale` (per listener transitions), `proxy_limit`,
`proxy_suppressed` (dropped events by reason, every 10 s), `proxy_drain`.

**Rate limiting.** One token bucket per listener for denies and header errors (10/s, burst 50),
and a global bucket of `proxy.log_rate` (1000/s) for all `proxy_conn` events. Dropped events are
counted and summarised in `proxy_suppressed`. Metrics are never sampled. `log_connections:
denied` emits only non-`allow` verdicts; `none` emits no `proxy_conn`. The unit leaves
journald's rate limit in place. The proxy's own limits are below journald's default.

**Metrics: on the proxy's own listener (`:9181/metrics`), not relayed by the agent.**
Reasons: (1) metrics must keep working while the agent is down or restarting, which is exactly
when the data path needs watching; (2) relaying needs a scrape-and-merge path in the agent that
adds latency, failure modes and code; (3) the counters are owned by the process that increments
them, like D15's "Reporter is the single source of truth". The cost is a second scrape target
per host. The format is Prometheus text 0.0.4, written without client_golang, like the agent's
(D15).

| Metric | Type | Labels |
|---|---|---|
| `nfsync_proxy_connections_total` | counter | `listener`, `verdict` |
| `nfsync_proxy_active_connections` | gauge | `listener` |
| `nfsync_proxy_bytes_total` | counter | `listener`, `direction` (`in`/`out`) |
| `nfsync_proxy_connection_duration_seconds` | histogram (coarse: 1 s … 1 h) | `listener` |
| `nfsync_proxy_backend_connect_seconds` | histogram (0.5 ms … 5 s) | `backend` |
| `nfsync_proxy_backend_connect_errors_total` | counter | `backend`, `server`, `reason` |
| `nfsync_proxy_server_up` | gauge | `backend`, `server` |
| `nfsync_proxy_health_checks_total` | counter | `backend`, `server`, `result` |
| `nfsync_proxy_header_errors_total` | counter | `listener`, `reason` |
| `nfsync_proxy_revoked_connections_total`, `nfsync_proxy_revocation_skipped_total` | counter | `listener` |
| `nfsync_proxy_listener_state` | gauge (1 for the current state) | `listener`, `state` (`enforcing`, `failed_closed`, `failed_closed_new`, `failed_open`) |
| `nfsync_proxy_limit_reached_total` | counter | `listener`, `scope` |
| `nfsync_proxy_dns_errors_total` | counter | `backend`, `server` |
| `nfsync_proxy_config_info` | gauge | `manifest_version`, `hash` |
| `nfsync_proxy_config_applied_timestamp_seconds`, `nfsync_proxy_events_suppressed_total` | gauge / counter | |

Label values come from validated names only. There are no client-address labels.

Agent-side changes: `nfsync_proxy_applied`, `nfsync_proxy_config_version` and
`nfsync_proxy_listeners` keep their meaning (now based on the acknowledgement).
`nfsync_proxy_reload_total` and `nfsync_proxy_last_reload_timestamp_seconds` are renamed to
`nfsync_proxy_handoff_total{result}` and `nfsync_proxy_last_handoff_timestamp_seconds`. In
`/status`, `proxy.last_reload*` becomes `proxy.last_handoff*`, `listeners[].haproxy_filtering`
becomes `listeners[].proxy_filtering`, `config_path` becomes `handoff_path`, and a new
`proxy.process` reports `running`, `pid`, `version` and `heartbeat_age_seconds`.

**Control socket** (D28). `control.sock` in the status directory (mode 0600; the peer must be
root or the proxy's user, checked with `SO_PEERCRED`) takes one JSON request per connection:
`{"op":"drain"|"ready","backend":...,"server":...}`. `nfsync proxy server drain|ready` is its
client. On an upgrade the new process removes and rebinds the path; the old one only closes its
descriptor, never the path.

### 3.8 Code layout

| Package | Content |
|---|---|
| `internal/proxy/proxyproto` | PROXY v1/v2 parser and v2 encoder. No I/O, fuzzed. |
| `internal/proxy/handoff` | `config.json`/`freshness.json`/`status.json` types, deterministic encoder (agent), strict reader with directory checks (proxy). |
| `internal/proxy/ipset` | Immutable IPv4/IPv6 interval sets with expiry, built from `lists.List`. |
| `internal/proxy` | Runtime: listeners, connection handler, balancer, health checker, resolver, limits, revocation, events, metrics, HTTP endpoint, drain. |
| `internal/proxy/tlshello` | ClientHello parser (server name, no allocation, fuzzed) and the SNI router. |
| `internal/proxy/clientlimit` | Per-client connection and rate limits. |
| `internal/apply/proxyhandoff` | Agent-side `reconcile.ProxyApplier`: compile, write, wait for the acknowledgement. Replaces `internal/apply/haproxy`. |
| `internal/securedir` | Directory ownership checks, moved from `internal/apply/haproxy/securedir.go` and shared with `state`. |

## 4. Data path

### 4.1 Goroutine model (the goroutine engine)

This was the first data path. Since the load test (section 8.4) the default is the event-loop
engine of section 4.6, which does the same work per connection without goroutines; the
goroutine engine remains for listeners whose socket has no descriptor and as an internal
fallback (`NFSYNC_PROXY_ENGINE=goroutine`). The keepalive, connection-table and panic rules
below apply to both engines.

- One accept goroutine per listener socket. It acquires a limit slot (section 2.8), accepts, and
  starts a handler goroutine.
- Handler goroutine: `TCP_NODELAY` (Go sets it on every TCP connection) and keepalive (idle
  60 s, interval 15 s, count 4, instead of Go's 15 s default). Keepalive is set once on the
  listening socket and Linux copies it to accepted sockets; the first connection on each socket
  checks that Go's accept did not overwrite it, which it does on listeners `net.FileListener`
  makes after an upgrade, and those get it per connection. Server sockets get no keepalive, as
  in HAProxy without `srvtcpka` (what 0.2.0 rendered). Then read the PROXY header if required;
  evaluate lists against the **current snapshot**, which is loaded once with an atomic pointer
  load; on deny, close. Then pick a server, dial (with retries), write the outgoing PROXY header
  and any leftover v1 payload, register the connection in the listener's connection table (for
  revocation and drain), and become the server→client copier. A second goroutine runs
  client→server. Clients usually finish first, so that goroutine has normally exited when the
  handler waits for it, and the join costs no wakeup.
- So: **two goroutines per established connection**, one per pre-backend connection, one per
  listener, one per health-checked address, one resolver per DNS-named server, one handoff
  watcher, plus the HTTP endpoint.
- Every handler runs under `defer recover()`. A panic closes that connection, logs an
  `error`-level event with the stack and increments `nfsync_proxy_panics_total`. Fatal runtime
  errors (map races, out of memory) cannot be recovered; the race detector in CI and the memory
  limit are the defence.
- The connection table is a sharded map keyed by connection ID, holding the client address and
  a close function. Revocation and drain walk it. The data path never takes its locks except at
  register and unregister.

### 4.2 Lookup cost

Each listener's snapshot holds two `ipset.Set`s (the deny union and the allow union). Each set is
two sorted slices of non-overlapping ranges (IPv4 as `uint32` pairs, IPv6 as 128-bit pairs) with
a per-range expiry time. Lookup is a binary search: about 17 comparisons for 100k ranges, with
no allocation. Expired ranges are skipped at lookup, and the set is rebuilt at the next expiry
time (a timer), so expiry works without the agent, as kernel element timeouts do (D15).
Building the sets for a 100k-entry list takes milliseconds and happens off the data path.

### 4.3 Copying: splice, and a buffered alternative

Confirmed in the Go 1.27 source:

- `(*net.TCPConn).ReadFrom` tries `spliceFrom` first, then `sendFile`
  (`/usr/local/go/src/net/tcpsock_posix.go:47-55`). `spliceFrom` accepts a `*TCPConn` source,
  optionally wrapped in an `*io.LimitedReader` (`/usr/local/go/src/net/splice_linux.go:14-48`).
  So `io.Copy(serverConn, clientConn)` between two `*net.TCPConn` uses `splice(2)` in both
  directions, with no userspace copy. Wrapping a connection in any other type (a `bufio.Reader`,
  a counting reader) silently disables it. The handler must pass the raw `*net.TCPConn`.
- `poll.Splice` takes a pipe from a `sync.Pool` for the whole call and moves data
  socket → pipe → socket in chunks of at most 1 MiB (`maxSpliceSize`). It sets each new pipe to
  1 MiB with `F_SETPIPE_SZ` and ignores errors
  (`/usr/local/go/src/internal/poll/splice_linux.go:14-26, 33-72, 225-238`). It loops until EOF,
  error, or the `LimitedReader` budget is used up, and **holds the pipe while it waits for data**
  (`spliceDrain` blocks in `waitRead` with the pipe checked out, lines 84-108).

Consequences at high concurrency:

1. An idle connection holds two pipes, so **6 file descriptors per connection** (2 sockets + 2
   pipes × 2 fds).
2. Pipe capacity is accounted per user against `fs.pipe-user-pages-soft` (16384 pages by
   default). Once the `nfsync-proxy` user is over it, `F_SETPIPE_SZ` to 1 MiB fails (ignored by
   Go), and new pipes are created with a minimal ring of 2 pages. Bulk transfers then move about
   8 KiB per pair of `splice` calls. This needs to be measured, not assumed.
3. Raising the soft limit lets every pipe hold up to 1 MiB in flight per direction when the
   destination is slow. That memory is charged to the unit's memory cgroup, so `MemoryMax`
   bounds it.

There are two copy engines, behind an internal setting used by the load tests:

- **`splice`**: `io.Copy` on raw `*net.TCPConn`s, wrapped in an `*io.LimitedReader` of 1 MiB
  per round so that progress is reported regularly (section 4.4). Few lines, stdlib only, no
  userspace copy.
- **`buffered`**: wait for readability without holding a buffer (`syscall.RawConn.Read` with a
  callback that returns `false` once, so the runtime poller waits), then take a 32 KiB buffer
  from a `sync.Pool`, read and write until `EAGAIN`, and return the buffer. Idle connections hold
  no buffer and no pipe (**2 fds per connection**). This is HAProxy's default model: kernel
  splicing in HAProxy is opt-in (`option splice-*`), and the rendered config does not enable it.
  `docs/aws-nlb-proxy.md:782` says HAProxy "splices data"; that sentence will be corrected.

**Result (load test, section 8.4): `buffered` is the default.** At 50k mostly idle connections
`splice` held 6 fds per connection and, through the bounded rounds of section 4.4, woke every
idle direction every 5 s, which used most of a 2-vCPU proxy's CPU at rest (about 0.12 cores
against 0.03 for `buffered`). `splice` stays as an internal setting for the load tests
(`NFSYNC_PROXY_COPY_ENGINE=splice`); shipping both as user-facing options is not planned (open
question 3).

The `buffered` copy runs inside one `RawConn.Read` per deadline period. Each `Read` starts by
resetting the runtime poller's readiness flag (`prepareRead`), so its first check is a
non-blocking `MSG_PEEK` of one byte on the socket. Inside the `Read`, the callback returns
`false` (wait) after a read returned `EAGAIN`: the poller is edge-triggered, and every arrival
after that read sets the flag again. Reads continue until `EAGAIN` even after a short read,
because a read stops at a FIN and returns only the data before it.

### 4.4 Deadlines, idle detection and half-close

- **`buffered`** (default): every chunk copied stores `lastActivity` (an atomic per
  connection). Each direction's read deadline is `lastActivity` + its idle timeout (`client` for
  client→server, `server` for server→client), set once and re-armed only when it fires. When it
  fires, the connection is closed (`close: idle_timeout`) only if neither direction moved a byte
  for the full timeout; otherwise the deadline is re-armed from the newer `lastActivity`. There
  are no rounds and no poke. A write that cannot proceed for the timeout (the destination's send
  buffer stays full) also ends the connection; its deadline is refreshed at most every quarter
  timeout.
- **`splice`** (load tests only): rounds are bounded by a 1 MiB `LimitedReader` and a 5 s
  maximum wait, so an active direction returns regularly, stores `lastActivity` and extends its
  deadline; an idle one re-checks `lastActivity` at the end of each round.
- **Half-close.** EOF on client→server calls `CloseWrite()` on the server socket (FIN) and lets
  server→client run to its own EOF, and vice versa. The connection closes when both directions
  are done. The remaining direction keeps its idle timeout, so a peer that half-closes and then
  never finishes is bounded.
- **Resets.** `ECONNRESET` on one side closes the other side with `SetLinger(0)`, so the reset
  propagates instead of turning into a clean FIN.
- Bytes are counted per direction from each round's return value. That feeds the event and
  `nfsync_proxy_bytes_total`.

### 4.5 Memory and limits (estimates to be replaced by measurements)

Per established connection, idle:

| Item | `splice` | `buffered` |
|---|---|---|
| 2 goroutine stacks (Go starts stacks at the observed average size, typically 2-8 KiB) | 4-16 KiB | 4-16 KiB |
| Connection struct, 2 × `netFD`/`pollDesc`, table entry | ~2 KiB | ~2 KiB |
| Userspace buffers | 0 | 0 idle; 2 × 32 KiB only while bytes are moving |
| Kernel: 2 sockets (idle, small receive queues) | ~4-8 KiB | ~4-8 KiB |
| Kernel: 2 pipes (inode, files, ring) | ~4-24 KiB | 0 |
| **Total, idle** | **~14-50 KiB** | **~10-26 KiB** |
| File descriptors | 6 | 2 |

At 50k concurrent mostly idle connections, that is about 0.5-1.2 GiB with `splice` and about
0.3-0.65 GiB with `buffered`, plus Go GC headroom (`GOMEMLIMIT` keeps it bounded). For comparison,
`docs/aws-nlb-proxy.md:791-795` plans 50-100 KB per busy HAProxy connection, much less when
idle. A 4 GiB `c7g.large` should hold 50k idle connections with either engine. A 2 GiB
`t4g.small` probably cannot with `splice`. Section 8.4 decides.

Measured (section 8.4 shakeout, `c7g.large`, `buffered`): about 770 MB RSS with 50k connections
held, 2 fds per connection, about 0.03 cores at rest. The event-loop engine (section 4.6): about
200 MB (HAProxy about 470 MB), plus about 330 MB of kernel socket memory for either.

Expected limits, in the order they are usually hit: network baseline bandwidth, EC2 conntrack
allowance, kernel conntrack (`docs/aws-nlb-proxy.md:832-856`, unchanged), then proxy memory.
Connection setup rate is CPU-bound: see section 8.4 for the measured rate and the gap to
HAProxy.

### 4.6 Event-loop engine (default)

The goroutine engine reached about two thirds of HAProxy's connection rate on `c7g.large`
(section 8.4.1). The cost was not the proxy's own work but the runtime's per connection: two
goroutines, a poller registration per socket, scheduler wakeups and timers. On EC2 these cost
several times what they cost on bare metal. The event-loop engine
(`internal/proxy/evloop.go`) keeps every decision of sections 2 and 4.1-4.4 and changes only who
runs them:

- **Loops.** One loop per `GOMAXPROCS`, each a goroutine locked to its thread with its own
  `epoll` instance. A loop serves every connection it accepted, from start to close: PROXY
  header, admission, connect, copy, close. No goroutine is created and none parks per
  connection.
- **Listening sockets** are duplicated, taken out of the runtime's poller (it would otherwise
  wake on every arrival), and registered in every loop, level-triggered with `EPOLLEXCLUSIVE`, so
  that one loop wakes per arrival. A loop accepts at most 64 connections per wakeup. Limits are
  taken before `accept` as in section 2.8: at a limit, the loop takes the listener out of its
  `epoll` set until the limiter has a free slot, and connections wait in the kernel's accept
  queue. Upgrades (section 5.3) hand over duplicates of the same descriptors.
- **Connect.** `backend.Dialing` gives the loop the manager's server choice, retries and
  accounting, while the loop makes nonblocking `connect` calls and runs the connect timeout. The
  outgoing PROXY header is written when the socket becomes writable. A connector that is not the
  backend manager (tests) connects in a goroutine and hands the socket back.
- **Copy.** Sockets are registered edge-triggered for reading, writing and hang-up. Data moves
  through one 32 KiB buffer per loop. Bytes a destination does not take are kept for that
  connection until it is writable again, and reading from the source stops meanwhile
  (backpressure). A connection's turn ends after 16 reads, so a fast transfer cannot starve the
  others. Half-close, reset propagation and the close reasons are those of section 4.4.
- **Deadlines.** Each connection has one timer in its loop's heap, for its current deadline:
  PROXY header, connect attempt, or last activity plus the idle timeout (the shorter of
  `client` and `server`). Activity only records the time, and a timer that fires early is
  re-armed from it. A connection that closes leaves the heap.
- **Other goroutines** (revocation, drain, config changes, limiter releases) reach a loop through
  an inbox signalled by an `eventfd`. Sockets are closed only by their loop, so a descriptor
  number is never reused while an event for it may still be pending.
- **Logging.** Loops hand connection events to a writer goroutine through a bounded queue (4096
  records). When it is full, events are dropped and counted (`proxy_suppressed`,
  `log_queue_full`), so a stalled log destination cannot stall the loops.
- **Panics** end only the connection being served, as in section 4.1.

Two details matter for latency on a 2-vCPU host (section 8.4.1):

- **No allocation per connection** beyond the connection-table entry. Connection structures are
  reused per loop (a late abort or timer from an earlier use is recognised and ignored), the
  backend dial state is embedded, `accept4`/`connect`/`read`/`write` are raw system calls with
  their addresses held in the loop, and the timer heap is typed. Before this, the garbage
  collector ran several times a second over a small heap, and its work delayed the loops: p99
  connect latency was 250-500 ms at 25-30k connections/s, against 2 ms for HAProxy.
- **Poll before blocking.** A loop first polls `epoll` without blocking, as a raw system call,
  and blocks in `epoll_wait` only when nothing is ready. A blocking system call lets the
  runtime hand the loop's processor to another thread, which costs futex wakeups and delays the
  loop when it returns.

Memory per idle connection is two sockets and a reused connection structure of about 1 KiB, with
no goroutine stacks.

### 4.7 UDP listeners (D28)

`internal/proxy/evudp.go`, on the event loops whatever the TCP engine.

- **Sockets.** One socket per UDP listener (`udp/addr:port` in the upgrade handoff), served by one
  loop chosen by a hash of its bind key, so the listener's flow table needs no lock. A listener is
  therefore bounded by one CPU; `SO_REUSEPORT` with a socket per loop would lift that at the cost
  of more sockets to hand over, and is left until a measurement asks for it.
- **Flows.** A flow is one client address and port. Its first datagram is decided like a TCP
  connection: the listener's lists and staleness state, the listener and global limits, the
  per-client limits, then a server from the backend manager (`Dialing.Next`; a full server set
  drops the datagram rather than queueing). The flow gets a connected UDP socket to that server,
  registered level-triggered in the same loop. Datagrams in either direction are forwarded at
  once (`recvfrom`/`write` and `read`/`sendto`, raw system calls, one 64 KiB buffer per loop, up
  to 64 datagrams per socket per wakeup). With `send_proxy_v2`, every datagram to the server
  carries a PROXY v2 header (transport DGRAM), built once per flow and copied in front of the
  payload in the loop's buffer.
- **End.** A flow ends after `timeouts.udp` (30s) without datagrams either way (a sweep every
  second), on an ICMP port unreachable from the server (`ECONNREFUSED`), on revocation or drain
  (it is in the connection table like a TCP connection), and logs one `proxy_conn` event with
  its byte counts. A send that would block drops the datagram, as the network would.
- **Removal and upgrades.** A removed listener stops reading at once but its descriptor stays open
  until its last flow ends, so the old process of an upgrade keeps delivering replies to its
  flows while the new one, which reads the same socket, starts new flows.
- **What servers see.** The proxy's address. UDP from an NLB carries the client address in the IP
  header (no PROXY header exists for UDP target groups), so the proxy host's nftables filters UDP
  clients directly; spoofing the source towards servers (`IP_TRANSPARENT`) would need
  `CAP_NET_ADMIN` and routing changes on the servers, and is not done.

## 5. Lifecycle

### 5.1 Start

1. systemd starts `nfsync proxy`. It opens its HTTP endpoint (`/healthz` 503) and sends
   `READY=1`. Readiness means "running", not "serving", so a missing config does not make the
   unit fail.
2. It reads `config.json` if present. On a fresh boot it is absent (tmpfs), so it waits for the
   watcher.
3. With a valid config, it binds every listener (all or nothing), starts resolvers and health
   checks, swaps in the snapshot, writes `status.json` (`applied`), and `/healthz` becomes 200.
4. Startup order does not matter. If the agent starts first, it writes the file and sees "proxy
   not running" (no rollback). The proxy picks the file up when it starts, and the agent's next
   pass sees the acknowledgement.

At boot, the agent's `run` restores last-known-good without network access, so the proxy serves
shortly after `nfsync.service` starts. Today HAProxy may start earlier from files of a previous
boot (`docs/proxy-mode.md:321`). The new order is a little later and always nftables-first.

### 5.2 Config update (in place)

The proxy builds a new snapshot next to the old one:

| Change | Effect |
|---|---|
| Listener unchanged (same name, address, port) | Socket kept. New connections see the new snapshot (lists, backend, timeouts). |
| Listener added, or address/port changed | New socket bound **before** the swap. If any bind fails, the whole generation is rejected, new sockets are closed, the old snapshot stays, and the agent rolls back. |
| Listener removed | Socket closed after the swap. Its connections are drained: they continue for up to `--drain-timeout`, then they are closed (`close: drain`). Revocation still applies during the drain, against the last lists of that listener. |
| Backend or server changed | New connections use the new snapshot. Existing connections keep their server connection. Health state carries over by identity (section 2.5). |
| Timeouts changed | Apply from each direction's next deadline refresh. |
| List contents changed | Sets swapped. **Revocation** runs (below). |
| `max_staleness`/`on_failure` changed | Re-evaluated immediately (section 6). |

**Revocation** (applies D14 to the proxy): for each established connection of a listener whose
lists changed, evaluate the client address against the old and the new snapshot (deny, allow,
then the listener's failed state). Close the connection **only if it was allowed before and is
denied now**. A connection that was allowed under a failed-open state and is still allowed is not
touched. Limits:

- the listener's `revocation.drop_established` (default `true`); `false` skips closing;
- `revocation.max_kills` (default 5000): if the candidates exceed it, none are closed, and the
  skip is logged and counted (`nfsync_proxy_revocation_skipped_total`), as nftables does;
- the local `revocation.methods` must include `proxy` (default);
- nothing is revoked when the change is a rollback restore (D14: rolled-back changes never
  revoke) or the first config after start.

Closing is an orderly close of both sockets with `SetLinger(0)` on the client side (RST), so a
client behind the NLB notices at once. The event is `proxy_conn` with `close: revoked`, plus a
per-change `proxy_revoke` summary. Revocation runs right after the swap. There is no rollback
timer for list-only changes on the proxy side (the agent's rollback, if any, sends a new
handoff, and closed connections are not resurrected, as in spec 8).

### 5.3 Binary upgrade (socket handoff)

Decision 2. After the package, AMI or a copy has replaced `/usr/bin/nfsync`:
`systemctl reload nfsync-proxy`.

1. `ExecReload=/usr/bin/nfsync proxy reload --pid $MAINPID` sends `SIGUSR2` to the running
   process (P1) and waits, up to `--timeout` (60 s), until `status.json` names a new `pid` with a
   later `started_at` and `result: applied`. It exits non-zero otherwise, so a failed upgrade
   makes `systemctl reload` fail visibly. No control socket: the status file already exists.
2. P1 starts P2 = `/usr/bin/nfsync proxy` with the same arguments, passing every listening
   socket (data listeners and `:9181`) as inherited file descriptors (`exec.Cmd.ExtraFiles`),
   plus one pipe. The environment variable `NFSYNC_PROXY_INHERIT` maps each descriptor to its
   bind address (`3=tcp:0.0.0.0:443,4=tcp:[::]:5432,...`). Over the pipe P1 sends its health and
   DNS state (JSON), so P2 does not start with optimistic health states.
3. P2 reads `config.json`, takes each inherited socket whose address matches a listener (or the
   HTTP endpoint), binds any new listener, and closes inherited sockets it no longer needs. It
   starts health checks and resolvers from the inherited state and starts accepting. Until P1
   stops, both processes accept from the same socket, which is harmless: it is one accept queue.
4. P2 writes `status.json` (its own `pid`), tells systemd `MAINPID=<P2>` and `READY=1`
   (`NotifyAccess=all` allows it), and writes "ready" on the pipe.
5. P1 stops accepting and closes its copies of the listening sockets. The sockets stay open
   because P2 holds them; nothing is reset or refused. P1 drains its established connections
   for up to `--upgrade-drain-timeout` (default 1 h, so long database sessions usually end on
   their own), keeps enforcing revocation from its last snapshot, then closes the rest
   (`close: drain`) and exits 0.

Failure handling. If P2 exits, fails to load the config or bind a new listener, or is not ready
within 30 s, P1 kills it, keeps accepting, logs `proxy_upgrade` with the error, and `reload`
exits non-zero. One upgrade at a time: `SIGUSR2` during an upgrade, or while a drained P1 still
runs, is refused with a log line. Established connections never move between processes; the
handoff covers listening sockets only.

Systemd. Default `KillMode=control-group`: `systemctl stop` sends `SIGTERM` to both the new main
process and a P1 still draining, and both drain (section 5.4). `TimeoutStopSec` bounds that.

**Drained restart.** `systemctl restart nfsync-proxy` still works and is the fallback when the
handoff fails: the process stops as in section 5.4 and the new binary binds again. There the
ports close for a moment, so behind a load balancer set `--stop-grace` to at least the time it
needs to mark the host unhealthy (NLB: `interval × unhealthy_threshold`, 20 s with the Terraform
module's defaults, plus a margin); the module and the AMI set it, and the shipped default is `0`.

### 5.4 Stop and drain

On `SIGTERM`:

1. Send `STOPPING=1`. `/healthz` turns 503.
2. With `--stop-grace` > 0, keep accepting for that long, so a load balancer that health-checks
   `:9181` can stop sending new flows first. The ASG's deregistration delay usually covers this,
   so the default is 0.
3. Close all listeners and stop health checks and resolvers.
4. Drain established connections for up to `--drain-timeout` (default 120 s), then close the
   rest (`close: drain`). Exit 0.

A second `SIGTERM` or `SIGINT` skips the drain.

### 5.5 Crash

The kernel closes every socket of the process: clients and servers see FIN or RST. systemd
restarts the proxy after 1 s. The new process reads `config.json` (still in `/run`), binds and
serves again. `/healthz` is 503 in between. Health state starts fresh, because there was no
handoff. Connections are not recoverable. This is the main operational cost of a single-process
design (section 1.3).

### 5.6 Agent down

The proxy keeps its snapshot and keeps serving. Lists still expire. DNS and health checks
continue. No new config arrives. `freshness.json` stops changing, so a listener with
`max_staleness` reaches its `on_failure` state once the configured staleness has passed since
`staleness_reference` (section 6). The proxy's `/healthz` stays 200. The agent's `/healthz` is
unavailable, which is why the NLB should check `:9181`.

## 6. Failure behaviour

| Situation | What happens |
|---|---|
| First boot, nothing applied yet | nftables baseline. The proxy has no `config.json`, binds nothing, `/healthz` (both) 503. |
| New manifest fails signature, hash, schema or stanza validation | Rejected by the agent before any change. Neither nftables nor the proxy changes. |
| The proxy rejects a handoff (invalid file, insecure directory, failed validation, a listener cannot bind) | The proxy keeps its previous snapshot. The agent sees `rejected` and rolls back nftables and the handoff (D18). The manifest is remembered as rejected until a different one is published. |
| The proxy does not acknowledge within `check_timeout` but its heartbeat is alive | Treated as rejected (rollback). |
| The proxy is not running when the agent applies | nftables applied, handoff written, no rollback. Agent `/status`: `proxy.applied: false`, "proxy not running". Agent `/healthz` 503. The proxy applies the file when it starts. |
| Rollback timer reverts a structural nftables change | The agent also writes the previous `config.json`. The proxy swaps back. No revocation on a restore. Closed connections are not resurrected. |
| Config source unreachable | Both keep last-known-good. The agent keeps writing `freshness.json` with an unchanged `staleness_reference`. Healthy but stale. |
| A listener's `max_staleness` is exceeded, `on_failure: closed` (default) | New connections on that listener are refused right after the header (`verdict: fail_closed`). Established connections are closed, subject to `max_kills`, as for a failed-closed policy (D14). `/healthz` stays 200, as for nftables policies. |
| ... `on_failure: closed_new` (D25) | New connections refused. Established connections continue. Nothing is revoked on the transition. |
| ... `on_failure: open` | Honoured only if the handoff's `local.allow_fail_open` is true. Then lists are ignored for new connections, with a `warn` event every minute and `nfsync_proxy_listener_state{state="failed_open"}`. Otherwise treated as `closed`, with a warning. |
| Staleness recovers (a fresh `freshness.json`) | The listener goes back to `enforcing`. Connections accepted while failed open are evaluated against the lists like a list change (revocation). |
| Agent down | The proxy keeps serving its last config. Staleness counts from the last `staleness_reference`, so a long agent outage leads listeners with `max_staleness` into their `on_failure` state. Without `max_staleness`, nothing changes. |
| Agent restart | Same `config.json` bytes, no change at the proxy, no connection affected. |
| Proxy crash | All proxied connections on the host are lost. Restart after 1 s from `config.json`. `/healthz` 503 meanwhile. |
| Proxy upgrade, new binary fails | The old process keeps serving; `systemctl reload` fails. (With `systemctl restart`, the host serves nothing until a working binary starts; the load balancer uses other hosts.) |
| Reboot | `/run` is empty. nftables last-known-good is restored early (`apply-baseline`). The proxy waits until `nfsync run` writes `config.json`. It never serves a config from a previous boot. |
| All servers of a backend down or unresolved | New connections closed at once (`verdict: no_server`). `/healthz` stays 200 (as today; open question 4). |
| Backend connect fails | Up to 3 attempts on different servers, then close (`verdict: connect_failed`). |
| DNS resolution fails | The last good address is kept. A server that has never resolved is down. Reported, retried every `resolve_interval`. The manifest is not rejected. |
| Global or listener connection limit reached | The listener stops accepting. Connections wait in the kernel backlog. |
| PROXY header missing, invalid, too long or late | Connection closed without a reply. Counted and logged (rate-limited). |
| Out of memory (`MemoryMax`) | The kernel kills the proxy: same as a crash. |
| Handoff directory tampered with (owner or mode) | The proxy refuses to read it, keeps its snapshot, reports the error. The agent reports it too. |

**Fail-closed invariants**:

1. The proxy never forwards a client of a listener whose lists it does not hold. Listener and
   lists arrive in one file and are applied atomically. A missing list rejects the generation.
2. Without a config from this boot, nothing is bound.
3. A proxy problem never weakens nftables: the agent never falls back to the baseline because of
   the proxy (D18), and rollbacks restore both sides together.

## 7. Security

### 7.1 Attack surface

| Surface | Exposure | Notes |
|---|---|---|
| Data listeners: PROXY parser, then a byte copy | Internet (through the NLB) | The only code that parses attacker-controlled bytes is the PROXY parser. After the header, bytes are copied without inspection. |
| `:9181` HTTP endpoint | LB subnets (safe list), loopback | GET/HEAD on three paths. D24 server limits (`ReadHeaderTimeout` 5 s, `MaxHeaderBytes` 16 KiB, ...). Optional PROXY header with addresses ignored. |
| Health checks and backend connections | Backends' responses | Health checks read nothing. Backend bytes are copied, not parsed. |
| DNS responses | Resolvers in `resolv.conf` | Go's resolver. A spoofed answer can redirect a backend, the same exposure as HAProxy's libc resolution. DNSSEC is not validated (unchanged). |
| Handoff files | root only | Strictly decoded and validated again. |

Unchanged: on `accept_proxy` ports the nftables policy must admit only the load balancer,
because anything that can connect directly can forge a header (`docs/aws-nlb-proxy.md`, Option
B). `nfsync validate` keeps warning about `accept_proxy` without lists, and gains a warning when
the policy on an `accept_proxy` port is `deny_listed`. The lists stay readable by the proxy user
but are no longer world-readable files (today `0644`, D24).

### 7.2 Input limits

| Input | Limit |
|---|---|
| PROXY v1 line | 107 bytes |
| PROXY v2 payload (`len`) | 2048 bytes, 32 TLVs |
| PROXY header time | `timeouts.proxy_header` (3 s), absolute |
| HTTP endpoint | D24 limits |
| `config.json` | 256 MiB, strict JSON, unknown fields rejected |
| `status.json` (read by the agent) | 64 KiB |
| Control socket message | 4 KiB |
| Connections | global and per-listener limits (section 2.8) |

### 7.3 Fuzzing plan for the PROXY parser

- **Native Go fuzz targets** (`go test -fuzz`) in `internal/proxy/proxyproto`:
  - `FuzzParse`: arbitrary bytes in. Invariants: no panic; it never reports consuming more
    bytes than it was given or more than the header length; on success, encoding the
    parsed command and addresses as v2 and parsing again gives the same command and addresses
    (TLVs and the version are not carried over); v1 results contain only valid `netip.Addr`s and
    ports in range; a reported "need N more bytes" is consistent with the input.
  - `FuzzParseChunked`: the same input split at fuzzer-chosen boundaries and fed incrementally,
    which must give the same result as one shot (TCP segmentation).
  - `FuzzRoundTrip`: structured input (addresses, ports, TLV list) → `Encode` → `Parse` →
    equal.
- **Seed corpus** in `testdata/fuzz/`: valid v1 TCP4/TCP6/UNKNOWN; valid v2 PROXY/LOCAL with
  and without TLVs; a captured AWS NLB header with the VPC endpoint TLV and the 23-byte health
  check header documented in `docs/aws-nlb-proxy.md`; truncated headers at every byte; `len` at
  0, at the address size − 1, at the maximum and above; overlapping and overrunning TLVs; CRC32C
  valid and invalid; v1 with leading zeros, double spaces, a missing CR, and 108 bytes.
- **Differential fuzzing**: a test-only module under `test/fuzz/` (keeping the main module
  dependency-free) compares accept/reject decisions and parsed addresses with an independent Go
  implementation (for example `github.com/pires/go-proxyproto`). Every disagreement is either a
  bug or a documented strictness difference listed in the test.
- **CI**: each fuzz target for 60 s on every pull request touching the package. A nightly job
  runs 30 min per target and stores new corpus entries as artifacts for review. Crashers are
  committed as regression seeds.
- `FuzzHandoffDecode` for the proxy's `config.json` reader and `FuzzStatusDecode` for the agent's
  `status.json` reader are run the same way.

### 7.4 Sandboxing and privilege

See sections 3.3 and 3.5. In short: separate user, no root, a single optional capability,
read-only file system except its runtime directory, `@system-service` minus `@privileged`, no
netlink, `MemoryDenyWriteExecute`, `NoNewPrivileges`. The agent loses its only reason to run
external binaries from manifest-driven input (`haproxy -c` on rendered files, D24), which
removes the config-injection class that `render.go:202-239` defends against.

## 8. Testing and acceptance

### 8.1 Unit tests (`make test`, unprivileged)

- `proxyproto`: table tests for every rule in section 2.2, the encoder, and CRC32C.
- `ipset`: matches `nft`-side semantics on the same lists (shared fixtures with
  `internal/render` tests), boundaries, IPv4-mapped IPv6, expiry at exact times (with a fake
  clock).
- Balancer: distributions for `roundrobin` and `leastconn`; `source` stability (only the clients
  of a removed server move); eligibility filtering.
- Health checker with a fake dialer and clock: fall/rise, initial state, carry-over by identity.
- Handoff: deterministic encoding (golden files in `testdata/`, regenerated with `-update`),
  strict decoding, directory checks (reusing the D24 tests), agent-side wait logic with a fake
  status file (applied, rejected, not running, timeout).
- Reconcile: the existing proxy tests (`internal/reconcile/proxy_test.go`) adapted to the new
  applier, including rollback when the proxy rejects, and no rollback when the proxy is not
  running.
- Data path over loopback (no privileges needed): half-close both ways, resets, idle timeouts
  with one-way traffic and with a trickle (the poke logic), leftover v1 bytes, outgoing PROXY
  header, revocation, drain, limits. Every test runs with `-race`.
- Leak checks: goroutine and fd counts return to their baseline after each data-path test.

### 8.2 Fuzzing

As in section 7.3.

### 8.3 Integration tests (replace `test/proxy`)

`test/proxy/run.sh` keeps its topology (`test/proxy/run.sh:1-31`: client, denied, LB, two echo
backends) but runs only the nfsync image, with no HAProxy image. `reload.sh` is deleted. Checks:

1. Everything the current test checks: `/healthz` 503 → 200, forwarding, nftables deny on the
   listener port, PROXY v2 lists (deny beats allow), backend switch with ~200 connections across
   the update and none failed, a rejected config changing nothing, restart without disruption,
   `/status` and `/metrics`.
2. **Revocation**: an established PROXY v2 connection is closed when its client is added to a
   deny list; not closed with `drop_established: false`; skipped above `max_kills`.
3. **Agent restart and agent stop**: 200 long-lived connections keep transferring.
4. **Proxy restart with the agent stopped**: the proxy serves from `config.json`.
5. **Reboot simulation**: clear `/run`, start only the proxy, verify nothing binds.
6. **Upgrade**: `systemctl reload` under a constant connection rate with no load balancer:
   zero refused or reset connections; established connections keep transferring on the old
   process. A broken new binary leaves the old one serving and fails the reload. A drained
   `systemctl restart` with a stop grace: no refused connections through the load balancer.
7. **Drain on stop**: connections finish within the drain timeout and are closed after it.
8. **Staleness**: a fake source outage with a short `max_staleness` on a listener, for each of
   `closed`, `closed_new` and `open` (with and without `allow_fail_open`).
9. **Health endpoint with a PROXY v2 `LOCAL` header** (the NLB health check case): 200.
10. **DNS**: a backend name in the container's `/etc/hosts` is changed; new connections follow
    within `resolve_interval`.
11. **Limits**: per-listener `max_connections` holds; excess connections wait and then succeed.
12. **Sandbox**: the systemd-in-container setup used for D24 runs `nfsync-proxy.service` with the
    unit as shipped.

Container and network naming stays `nfsync-proxy-it-<pid>*`, and everything is removed on exit.

### 8.4 Load test against HAProxy (gate for removal)

Run **before** the HAProxy code is deleted, on the same AWS instance type and AMI base, with the
same nftables config, alternating runs between the two engines (HAProxy 3.2 with today's
rendered config and `LimitNOFILE=1048576`; `nfsync proxy` with each copy engine).

- **Instance types**: `c7g.large` (primary) and `t4g.small` (smallest documented tier,
  `docs/aws-nlb-proxy.md:800-807`). Optional: `c7i.large` for x86.
- **Topology**: load generators (outside the target group) → NLB → 1 proxy host → backend host
  (a TCP echo server and `iperf3 -s`). Repeat without the NLB, generators → proxy directly, to
  remove NLB variance from the latency numbers.
- **Variants**: no PROXY header; `accept_proxy` with a 50k-entry allow list and a 10k-entry
  deny list; `send_proxy_v2`.

| # | Scenario | Measure |
|---|---|---|
| L1 | Connection rate: connect, 64-byte request/response, close; ramp until errors or 100 % CPU | Sustained new connections/s at < 0.1 % errors; CPU per 1k connections/s |
| L2 | Throughput: `iperf3 -P 16 -t 600` | Gbit/s and CPU at the instance's baseline bandwidth |
| L3 | Added latency: persistent connections, 64-byte echo at 1k and 10k req/s | p50/p99/p99.9 RTT minus the direct-to-backend RTT |
| L4 | 50k concurrent connections (49k idle, 1k echoing at 1 req/s) for 30 min | Proxy RSS, kernel memory (`Slab`, `sockstat`, pipe count), fds, CPU at rest, GC pause p99 |
| L5 | L4 plus a list update (50k entries, 10 % changed) every 10 s | Latency impact during swaps; RSS growth over 30 min |
| L6 | L1 at 50 % of the HAProxy maximum during a binary upgrade (`systemctl reload` for both) | Failed connections |
| L7 | 1-hour soak at 70 % of L1 with 10k concurrent connections | RSS and fd drift (leaks) |

**Pass criteria** (all required, per instance type; ratios against HAProxy on the same run day):

| Metric | Criterion |
|---|---|
| L1 connections/s | ≥ 80 % of HAProxy |
| L2 throughput | ≥ 95 % of HAProxy, or both at the instance's baseline bandwidth |
| L3 p99 added latency | ≤ HAProxy + 100 µs, and ≤ 1 ms absolute at 10k req/s |
| L3 p99.9 added latency | ≤ HAProxy + 1 ms |
| L4 memory (RSS + attributable kernel memory) | ≤ 2.5 × HAProxy, and fits in 50 % of instance RAM on `c7g.large`; on `t4g.small` either fits or the sizing guide states the lower connection count |
| L4 fds | Fit under `LimitNOFILE` with 2× headroom |
| L5 | No p99 regression > 20 % during swaps; RSS stable (< 5 % growth after warm-up) |
| L6 | 0 failed connections |
| L7 | No upward trend in RSS, goroutines or fds |

If a criterion fails, HAProxy is not removed. The options are, in order: optimise (copy engine,
pipe handling, allocation profiles), adjust the sizing documentation if the gap is small and
only in memory, or bring the decision back to the project owner. Results (raw data, scripts,
instance details) are committed under `test/load/` and summarised in the release notes and
`docs/aws-nlb-proxy.md` "Sizing", replacing the HAProxy-based estimates.

#### 8.4.1 Results (2026-12-10)

The rig is in `test/load/` (Terraform, `run.sh`, `analyze.py`). Stacks: proxy `c7g.large`
(load generator `c7g.4xlarge`, backend `c7g.2xlarge`) and proxy `t4g.small`. HAProxy 3.2.28 runs
the config nfsync 0.2.0 rendered. `run.sh remote` runs each stack from its own load generator.
The full matrix with the event-loop engine is at the end of this section; the steps before it
are how the engine got there.

Defects found and fixed in `nfsync proxy`:

1. **Listen backlog 128.** Go sizes the backlog from `/proc/sys/net/core/somaxconn`, which
   `ProcSubset=pid` hides; at 128 a burst overflowed the accept queue (SYN cookies, connect
   timeouts) at about 2000 connections/s. The proxy now re-listens with the largest backlog
   (`test/systemd` checks it under the real unit).
2. **`splice` at rest** (section 4.3): 6 fds per connection and a wakeup every 5 s per idle
   direction. `buffered` is now the default.
3. **Per-connection overhead**, cut by: keepalive inherited from the listener, no server-side
   keepalive, `Dialer.DialTCP` with a `netip.AddrPort` (no address parsing, no timer contexts),
   one `RawConn.Read` per deadline period in the copy, no channel allocation per limiter
   release, one stack growth per handler. CPU per connection at 15k connections/s on
   `c7g.large`: 91 µs before, 80 µs after; HAProxy 54 µs.

**L1, `c7g.large`, plain listener** (15 s steps, < 0.1 % errors): HAProxy 30k connections/s
(35k fails); `nfsync proxy` 17.5k before the optimisations, 20k after (22.5k fails). That is
**67 % of HAProxy: L1 fails the 80 % criterion.** Measured locally with both engines on two
CPUs, the same picture: 26.6 µs → 22.3 µs of CPU per connection, HAProxy 16.4 µs.

The remaining cost is the Go runtime's per-connection work: two goroutines, scheduler wakeups,
poller registration, deadlines, and the syscalls `net` adds (`getsockname`, `getpeername`,
`SO_ERROR`). HAProxy's event loop does none of it. On EC2 these weigh more than on bare metal
(thread wakeups are expensive in a VM): the gap is 26 µs per connection there, 6 µs locally.

**Event-loop prototype.** `test/load/evloop/main.go` is a Go forwarder on its own `epoll` loop
(one locked thread per CPU, `SO_REUSEPORT`, nonblocking connect, read/write copy, half-close)
with none of the proxy's features. Locally it uses 13.5 µs per connection (HAProxy 16.5 µs, `nfsync
proxy` 23.5 µs). So Go can match HAProxy's connection rate, but only by replacing the goroutine
model of section 4.1 with an event loop (open question 13, decided: build it).

**Event-loop engine (section 4.6), `c7g.large`, plain listener, same day as HAProxy:**

| | HAProxy 3.2 | `nfsync proxy`, goroutines | `nfsync proxy`, event loops |
|---|---|---|---|
| L1 maximum (< 0.1 % errors), 4 ramps each | 30k-32.5k/s | 20k/s | 32.5k/s |
| CPU per connection at 15k/s (user + sys) | 52 µs | 80 µs | 50 µs |
| p99 connect + 64-byte echo at 25k / 30k / 32.5k/s | 1.8 / 2.5 / 2.7 ms | fails at 22.5k | 1.8 / 2.3-2.4 / 2.9-3.1 ms |
| Locally, 2 CPUs, 6k/s: CPU per connection | 16.7 µs | 22.3 µs | 16.0 µs |

The first version of the engine reached the same rate but had a long latency tail (p90 29 ms,
p99 250-500 ms at 25-30k/s). Single-variable runs showed the cause: `GOGC=800` removed it, while
more processors, one loop, or no asynchronous preemption did not. The garbage collector was
running several times a second over a small heap. Removing the per-connection allocations
(section 4.6) removed the tail without changing `GOGC`. In every ramp the first step shows a few
hundred milliseconds at p99 for both engines (the proxy host warming up after an idle period);
the maxima above ignore it.

**Full matrix, run 12100339** (`test/load/results/12100339`, summary in
`summary-comparison.csv`). Rounds alternated HAProxy, nfsync, nfsync, HAProxy on the same hosts;
L1 is the best of each engine's two rounds, the rest its first round.

| | `c7g.large` HAProxy | `c7g.large` nfsync | `t4g.small` HAProxy | `t4g.small` nfsync |
|---|---|---|---|---|
| L1 maximum, plain / lists / PROXY v2 (conn/s) | 32.5k / 30k / 30k | 32.5k / 30k / 30k | 20k / 17.5k / 17.5k | 20k / 17.5k / 17.5k |
| L2 throughput (Gbit/s; backend alone 14.9 / 12.4) | 12.36 | 12.36 | 4.94 | 4.92 |
| L3 p99 RTT at 10k req/s, plain / lists / PROXY v2 (µs) | 210 / 205 / 201 | 198 / 198 / 211 | 1515 / 919 / 952 | 1118 / 1093 / 984 |
| L4 p99 RTT, 50k connections held (µs) | 302 | 369 | 3031 | 3769 |
| L5 p99 RTT, lists updated every 10 s (µs) | 404 | 537 | 3768 | 3887 |
| Peak RSS, 50k connections held (MB) | 468 | 198 | 468 | 244 |
| Held connections lost (of 50k) | 0 | 648 | 8 | 105 |
| L6: failed connections over two upgrades; p99 connect | 0; 41 ms | 0; 148 ms | 0; 57 ms | 0; 35 ms |
| L7 soak, 20 min: rate; errors; p99 connect | 22,750/s; 2.1 %; 4.9 ms | 22,750/s; 2.0 %; 3.1 ms | 12,250/s; 0; 44 ms | 14,000/s; 0; 42 ms |
| L7: RSS at the end; held connections lost (of 10k) | 174 MB; 0 | 59 MB; 0 | 145 MB; 0 | 52 MB; 0 |

L1, L2 and L3 meet their criteria on both stacks. The `c7g.large` soak errors (both engines,
echo timeouts) are the rig: the load generator's connection tracking. Through the NLB about half
of all new connections timed out for both engines alike: the rig's NLB has cross-zone load
balancing off and the proxy sits in one zone, so the NLB rows of L1 say nothing about the proxy
(L3 through the NLB, on long-lived connections, matched: p99 about 700-750 µs for both). The
kernel's socket memory for 50k held connections (about 330 MB of unreclaimable slab, the same
for both engines) comes on top of the RSS above.

The losses of held connections are the proxy's client keepalive (60 s, then 4 probes 15 s
apart) closing connections whose path had stopped answering: the `c7g.large` proxy host's
`TcpExtTCPAbortOnTimeout` was 648, exactly the connections lost. HAProxy without keepalive (as
0.2.0 rendered it) cannot notice a dead path and keeps such connections open; with the same
keepalive it lost 610 of 50k in an earlier run. A rerun with 9 probes (about 3 minutes 15 s of
silence before giving up) lost more, not fewer (1,998 of 50k within 10 minutes on `c7g.large`), so the paths stay dead
for minutes. Neither host runs netfilter connection tracking, so the packets are lost in the
VPC, not on the hosts. The keepalive stays at 4 probes.

Other findings:

- **Ephemeral ports per server address.** Linux `connect()` prefers even source ports. Once the
  even half of `ip_local_port_range` towards one server address and port is in use (about 32k
  with the rig's `1024 65535`, about 14k with the default `32768 60999`), every connect scans
  for a free port. Both engines then run out of CPU. HAProxy degraded without failures, while
  `nfsync proxy`, which has no limit on concurrent dials, collapsed. The rig spreads the echo
  backend over four ports. Bounding concurrent dials is open.
- **Keepalive in the rig.** With 50k connections held, about 1-6 % of the idle ones were closed
  after their keepalive probes went unanswered: captures showed the load generator's replies
  leaving it and never reaching the proxy, while probes in the other direction were answered.
  HAProxy with the same keepalive (`clitcpka` 60 s/15 s/4) lost 610 of 50k the same way.
  HAProxy without keepalive, as 0.2.0 rendered it, lost none. So L4/L5 loss counts compare
  different keepalive settings, and the drops themselves are not yet explained. The `t4g.small`
  proxy host is over its packets-per-second allowance for the whole hold test
  (`pps_allowance_exceeded`), which explains the drops there.
- **L3 (HAProxy, first round):** p99 RTT about 200-213 µs direct (backend alone: see the
  baselines), 707-727 µs through the NLB, at 1k and 10k requests/s.

## 9. Migration and removal plan

### 9.1 Release sequence

| Release | Content |
|---|---|
| **0.2.0** (released) | Changelog **Deprecated** notice for the HAProxy integration. |
| 0.3.0-rc.N | Built-in proxy and the new handoff. HAProxy code still in the tree **only** for the load-test comparison (section 8.4); not built into release artifacts. |
| **0.3.0** | Load test passed. HAProxy code, units, AMI parts and docs removed; the HAProxy agent settings are errors (decision 1). |

### 9.2 What is removed or changed

| Area | Files |
|---|---|
| Go code removed | `internal/apply/haproxy/` (`render.go`, `applier.go`, `securedir.go` moves to `internal/securedir`, tests, `testdata/*.golden`) |
| Go code changed | `cmd/nfsync/main.go` (imports, `newProxyApplier`, flags `--proxy-haproxy-bin`/`--proxy-config-dir`/`--proxy-reload-command`, `render --proxy` prints `config.json`, new `proxy` and `proxy reload` subcommands, usage text); `internal/config/types.go` (`ProxyConfig`, new stanza fields), `agent.go` (defaults, env, flags), `proxy.go` (new fields' validation, messages that mention HAProxy, `udpHint`), `manifest.go:337-392` (messages), `schema.go:125`; `schema/agent-v1.json` and the manifest schema; `internal/reconcile/proxy.go`, `reconcile.go`, `rollback.go`; `internal/report/report.go`, `metrics.go`, `redact.go` (comment), `proxy_test.go`; `internal/build/project.go`, `diff_proxy.go` (new fields); `internal/apply/cmdenv/cmdenv.go` (comment) |
| systemd | Delete `packaging/systemd/haproxy.service.d/`. Rewrite `packaging/systemd/nfsync.service.d/proxy.conf`. Update comments in `packaging/systemd/nfsync.service:26-30`. Add `packaging/systemd/nfsync-proxy.service` and `packaging/sysusers.d/nfsync-proxy.conf`. |
| Packer AMI | `nfsync-proxy.pkr.hcl`: drop `haproxy_version`, `haproxy_nofile`, the `haproxy` tag and the HAProxy part of the description. `scripts/install.sh`: no `dnf install haproxy`/versionlock, no SELinux boolean, no `/etc/haproxy`; install and enable `nfsync-proxy.service` and sysusers; `files/haproxy-ami.conf` is replaced by `files/nfsync-proxy-ami.conf` (`ConditionPathExists`, `LimitNOFILE`, `GOMEMLIMIT`). `scripts/cleanup.sh`: remove `/etc/haproxy/nfsync/*`. `files/nfsync-configure`: start `nfsync-proxy.service`; comment at line 67. README. |
| Terraform module | `main.tf:43-50`: the agent config `proxy` block (no `config_dir`/`reload_command`; `proxy.max_connections` etc. as inputs). Health check default port 9181. Remove the PROXY v2 `check` block (`main.tf:211-215`) and deprecate `on_traffic_port` (kept for one release, warns). Add the safe-list entry for 9181 from the NLB subnets. `variables.tf:58-59` (reserve 9181 as well as 9180), descriptions at 54, 71, 116-140, 153. README. `examples/basic` README and `backend.tf` comments. |
| Tests | `test/proxy/run.sh`, `publish.sh`, `ithelper`; delete `reload.sh`; `Makefile` `proxy-integration` comment; new `test/fuzz/`, `test/load/`. |
| Docs | `README.md` (Proxy mode section lines 64-70, setup note 126-127, docs index 189-192, `render` row 208, Known limitations 234-239, `make proxy-integration` 267); `docs/proxy-mode.md` (rewrite); `docs/aws-nlb-proxy.md` (architecture, Option B health checks, "HAProxy version" section removed, Sizing, Operations, Limitations); `docs/agent-config.md:90-104, 257, 302`; `docs/operations.md:67`; `docs/publishing.md:380, 428-454`; `SECURITY.md:36` (scope now includes the proxy data path); `CONTRIBUTING.md:30`; `nfsync-spec.md` section 14 and a new decision D26 that supersedes the HAProxy parts of D18 and D24. |

### 9.3 Upgrade steps for existing proxy-mode users

None (decision 1): there are no production proxy-mode deployments. Test hosts are rebuilt from
the 0.3.0 AMI. The behaviour differences from the HAProxy implementation (revocation on option B
listeners, DNS re-resolution, `balance: source` hashing, the 3 s PROXY header deadline,
connection events, metric and `/status` renames) go in the changelog as plain descriptions.

### 9.4 Changelog notes (0.3.0)

Under **Changed** (each with its migration note from sections 2.11 and 9.3):

- Proxy mode no longer uses HAProxy: `nfsync proxy` runs as `nfsync-proxy.service` (user
  `nfsync-proxy`) and gets its config from the agent through `/run/nfsync/proxy`. Config and list
  changes apply in place. Binary upgrades with `systemctl reload nfsync-proxy` keep every port open. Existing manifests
  keep working. Link to the upgrade steps.
- Listeners with lists now revoke established connections of newly denied clients.
- Backend DNS names are re-resolved; an unresolvable name marks the server down instead of
  rejecting the manifest.
- `balance: "source"` uses rendezvous hashing (one-time reassignment).
- Metric and `/status` renames (section 3.7).
- Terraform module: health check on port 9181, which accepts the NLB's PROXY v2 header;
  `on_traffic_port` deprecated.

Under **Added**: the new listener and stanza fields (with the warning that older agents reject
manifests using them), connection events, proxy metrics on `:9181/metrics`.

Under **Removed**: `proxy.haproxy_bin`, `proxy.reload_command`, `proxy.config_dir` and their flags
and environment variables (rejected);
`packaging/systemd/haproxy.service.d/`; HAProxy in the AMI (`haproxy_version`, `haproxy_nofile`).

## 10. Open questions

1. **Resolved (decision 2): socket handoff by inherited file descriptors, no `SO_REUSEPORT`.** Original question: **Listener fd passing instead of `SO_REUSEPORT` for upgrades.** Passing the listening sockets
   to P2 over `SCM_RIGHTS` avoids the accept-queue reset window on kernels before 5.14 (EL8,
   Ubuntu 20.04, Debian 11) and keeps one socket per port. It costs a little more code. Should it
   replace `SO_REUSEPORT`, or only serve as the pre-5.14 path?
2. **Health endpoint location.** This note puts the NLB health check on the proxy (`:9181`). The
   alternative is to keep it on the agent and teach the agent's listener to skip a PROXY header.
   That keeps one port, but ties NLB health to agent uptime. Confirm the choice.
3. **Copy engine.** Should the default be decided only by the load test, or should `buffered` be
   the default from the start because of the fd and pipe accounting findings (section 4.3)? Should
   the setting stay internal, or become a documented local option?
4. **Backend health in `/healthz`.** Should the proxy's `/healthz` turn 503 when every server of
   every backend is down? Today it does not (`docs/aws-nlb-proxy.md:1067-1068`), and doing it
   fleet-wide would trigger the NLB's fail-open, but per-host differences (for example a host whose
   security group or route is broken) would be caught.
5. **Resolved (decision 5): on by default.** Original question: **`CAP_NET_BIND_SERVICE` by default.** On by default for usability (the manifest decides
   ports), or off by default with a documented drop-in, accepting a rollback when someone first
   publishes a low port?
6. **Multi-address DNS names.** Use only the first address (as proposed), or treat every resolved
   address as a server with its own health state (useful for names that front several
   instances)?
7. **Resolved (decision 3): staleness keeps counting.** Original question: **Staleness evaluated by the proxy while the agent is down.** This is stricter than nftables,
   which keeps its last state when the agent is down. Is a long agent outage leading listeners
   with `max_staleness` into `on_failure` the intended semantics, or should the proxy freeze
   staleness while the agent is not running?
8. **Forwarding the AWS VPC endpoint TLV** (`PP2_TYPE_AWS`) to backends with `send_proxy_v2`, and
   matching on it in lists (allowing a PrivateLink endpoint rather than an address). Useful for
   PrivateLink setups, where the source address is always the NLB's.
9. **Resolved (decision 4): `all`.** Original question: **Connection events by default.** `log_connections: all` at 1000 events/s can be a large
   journal volume on busy hosts. Should the default be `denied`?
10. **SELinux.** Ship a minimal policy module for `nfsync proxy` on the RHEL family, or document
    running unconfined like the agent?
11. **Kubernetes.** `docs/kubernetes.md` covers filter mode only. Is a proxy-mode DaemonSet (two
    containers sharing an `emptyDir` for the handoff) in scope for 0.3.0?
12. **Load-test ownership and budget.** Who runs section 8.4 (AWS account, instance hours), and
    is "same run day" alternation enough to control for noisy neighbours, or should dedicated
    hosts be used?
13. **Connection rate (L1 fails).** *Decided 2026-12-10: (b).* With goroutines `nfsync proxy`
    reached 67 % of HAProxy's new-connection rate on `c7g.large` (section 8.4.1); the criterion
    is 80 %. Options were: (a) accept it and state the measured rates in the sizing guide;
    (b) build an event-loop engine; (c) keep HAProxy as a supported alternative for
    connection-heavy hosts. The event-loop engine (section 4.6) is the default and matches
    HAProxy's rate and CPU per connection.
