# nfsync: Project Specification

> Working name: `nfsync` (alternative considered: `nfmirror`). Check for name collisions on GitHub and package registries before publishing.

This document is the design brief for a coding agent. It captures decisions already made, the reasoning behind them, and the build order. Where something is marked **DECIDED**, implement it as written. Where it is marked **OPEN**, pick a sensible default, note it in the code, and flag it in the PR.

---

## 1. Purpose

`nfsync` keeps nftables rulesets (primarily IP allow/deny filtering) in sync across many hosts and environments, from a central, version-controlled configuration source, without redeploying infrastructure.

Motivations:

- Cloud security groups have rule and quota limits, and changing them requires cloud API access or deploys.
- The solution must be **cloud-agnostic** (works on AWS, other clouds, bare metal).
- Configs and IP lists should be authored in git, validated in CI, signed, and published; hosts pull and enforce them safely.

### Non-goals (for now)

- Non-Linux platforms. nftables is Linux-only; "any system" means any Linux with `nf_tables`.
- Managing cloud-provider resources (security groups, VPC route tables, load balancers).
- Replacing fail2ban, Docker's own nftables usage, etc. We coexist with them.

---

## 2. Deployment modes

| Mode | Name | Description | Milestone |
|---|---|---|---|
| **Option 1** | `filter` | Agent runs on the protected host (baked into image or installed via package/systemd). Pure firewall. No proxy. | **First** |
| **Option 2** | `proxy` | Agent runs on a dedicated host (typically an ASG behind an NLB or other LB) that fronts services which cannot run the agent. Same agent plus the built-in proxy (`nfsync proxy`, a separate unprivileged service; HAProxy until 0.3.0, see D27). Used only when the protected system cannot run the agent locally. | M6 (**see D18, D27**) |

(An ECS sidecar with `NET_ADMIN` on EC2-backed ECS using `awsvpc` networking is possible but not Fargate. This is a stretch goal, not part of the initial scope.)

One binary, one config schema. A config flag selects which appliers are registered.

---

## 3. Core concepts and architecture

```
 sources  ──►  reconciler  ──►  appliers
 (fetch)       (verify,         (nftables; proxy handoff)
               validate,
               diff, render)
                    │
                    ▼
               reporter (/healthz, /status, metrics)
```

Every trigger mode runs the same function:

```
fetch desired state → verify signature → verify list hashes → validate → render → atomic apply → persist last-known-good → report version
```

### Interfaces (Go)

- **Source**: `Fetch(ctx, lastETag string) (data []byte, etag string, changed bool, err error)`. Implementations: `file`, `http` (ETag / If-None-Match), `s3` (S3-compatible: S3, R2, MinIO), later `consul` (blocking query).
- **Trigger**: `static` (run once at start), `pull` (timer with jitter), later `watch` (Consul blocking query / long-poll). All call `reconcile()`.
- **Applier**: `Validate(desired) error`, `Apply(desired) error`, `Current() (State, error)`. Initial: `nftables`. Proxy mode: the handoff to the built-in proxy (`proxyhandoff`, D27; HAProxy before 0.3.0).
- **Reporter**: serves status, exposes applied version/hash, staleness, last error, enforcement state.

Keep all of these behind interfaces so alternate implementations (e.g. netlink vs. shelling out to `nft`) can be swapped without touching the core.

---

## 4. Config model

There are two kinds of configuration. **Do not mix them.**

### 4.1 Local agent config (trusted, never remotely modifiable)

Sources, in precedence order: CLI flags > environment variables > local file (`/etc/nfsync/agent.json`). The **safe list is merged across layers, not overridden**.

Contains:

- `source`: where to fetch the remote config (type, URL/bucket/path, credentials reference).
- `trigger`: `static` | `pull` (+ `interval`, `jitter`) | `watch`.
- `signing.public_keys`: ed25519 public keys trusted to sign remote configs.
- `safe_list`: **DECIDED**: the permanent guardrails. Local-only. Contains:
  - management ports (e.g. SSH 22, SSM as applicable) with allowed source CIDRs,
  - health-check source CIDRs and ports,
  - anything else that must never be blocked.
- `allow_fail_open`: boolean, default `false`. Remote config may *request* fail-open for a policy, but the agent only honors it if this is `true`.
- `state_dir`: where last-known-good and caches live (default `/var/lib/nfsync`; use a tmpfs location if secrets are involved).
- `table_name`: default `nfsync`. Agent owns `table inet nfsync` only.
- `mode`: `filter` (milestone 1) | `proxy` (M6, **see D18**).
- `listen`: address for `/healthz` and `/status` (default `127.0.0.1:9180`, configurable so a load balancer health check can reach it).
- Revocation capabilities and limits (see section 8).

### 4.2 Remote config document (the "manifest")

**DECIDED**: JSON is the canonical format, backed by a JSON Schema. One document with separate stanzas (`filter`, later `proxy`), each independently hashed so unchanged sections can be skipped on apply.

```json
{
  "$schema": "https://example.com/nfsync/schema/v1.json",
  "schema_version": 1,
  "version": 142,
  "filter": {
    "policies": [
      {
        "name": "public-web",
        "ports": { "tcp": [80, 443] },
        "mode": "deny_listed",
        "deny": ["blocklist-abuse", "blocklist-manual"],
        "on_failure": "closed",
        "max_staleness": "24h",
        "revocation": {
          "drop_established": true,
          "methods": ["rules", "conntrack", "sockets"],
          "max_kills": 5000
        }
      },
      {
        "name": "admin",
        "ports": { "tcp": [8443] },
        "mode": "allow_listed",
        "allow": ["office-vpn", "partners"],
        "deny": ["blocklist-manual"],
        "on_failure": "closed"
      }
    ],
    "lists": {
      "blocklist-abuse":  { "ref": "lists/blocklist-abuse.<sha256>.txt",  "sha256": "<sha256>" },
      "blocklist-manual": { "ref": "lists/blocklist-manual.<sha256>.txt", "sha256": "<sha256>" },
      "office-vpn":       { "ref": "lists/office-vpn.<sha256>.txt",       "sha256": "<sha256>" },
      "partners":         { "ref": "lists/partners.<sha256>.txt",         "sha256": "<sha256>", "source": "optional-override" }
    }
  }
}
```

(Signature lives in a separate `config.json.sig`; the manifest also carries `expires` and `environment`. See D5.)

Rules:

- `schema_version` is the schema's version. The agent must **refuse** documents with a newer `schema_version` than it understands.
- `version` is a monotonically increasing config version. The agent must not apply a lower version than the last applied one unless explicitly forced locally (anti-rollback).
- Reject **unknown fields** everywhere (`json.Decoder.DisallowUnknownFields`) and report the JSON path of the error. AI-generated configs frequently contain hallucinated keys, and silent acceptance would mean rules the author thinks exist do not.
- Accept JSONC (comments, trailing commas) as an authoring convenience. Strip before parsing. Canonical published form is plain JSON.
- Optional: `nfsync compile` converts YAML to canonical JSON at authoring time. The agent **only ever consumes canonical JSON**.
- Signing uses ed25519 over the signed manifest, which transitively covers lists via their sha256. **See D5**: detached signature over raw bytes, plus `expires` and `environment`.
- Go structs are the source of truth. Generate the JSON Schema from them (e.g. `github.com/invopop/jsonschema`) so schema and parser cannot drift. Publish the schema at a stable URL.

### 4.3 List files

Plain text, one entry per line:

```
# comment lines start with #
203.0.113.0/24      # partner A office
198.51.100.7        # single IP, treated as /32
2001:db8::/32       # IPv6
```

- Optional trailing `# note`. Optional gzip.
- Entries may be IPv4, IPv6, single IP, or CIDR. Mixed lists are split into v4 and v6 sets by the renderer.
- Later: optional per-entry expiry, e.g. `# expires=2026-12-09T00:00Z`, mapped to nftables per-element `timeout`.

### 4.4 Content-addressed distribution

```
config.json                              ← small, changes often, signed
lists/<name>.<sha256>.txt                ← immutable, cacheable forever
```

Agent loop:

1. Conditional fetch of `config.json` (ETag / If-None-Match). Verify the signature.
2. For each referenced list, compare the sha256 to the local cache. Download only on mismatch.
3. Verify the downloaded file's sha256 matches the manifest. Reject on mismatch.
4. Render, validate, apply, report.

Publishing order (done by the build tool): upload lists first, manifest last. The manifest is the pointer, so publishing is effectively atomic and there are no torn reads. Rollback means republishing an older manifest.

A list entry may carry its own `source` override so large lists can live elsewhere.

---

## 5. Policy semantics

Each policy has its own mode (no global host-wide mode):

| `mode` | Meaning |
|---|---|
| `allow_listed` | Block all, except the `allow` lists. Default verdict: **drop**. |
| `deny_listed` | Allow all, except the `deny` lists. Default verdict: **accept**. |

A policy may also carry both `allow` and `deny` lists (allow with exceptions). **Evaluation precedence (DECIDED, enforce in the renderer):**

1. Safe list (guardrails) → **accept**
2. Policy `deny` sets → **drop**
3. Policy `allow` sets → **accept**
4. Policy default verdict (`allow_listed` → drop, `deny_listed` → accept)
5. Generic `ct state established,related accept` (return traffic for outbound-initiated flows etc.)
6. Chain default policy: **drop** (see D3/D4 for how this is implemented without affecting non-local traffic)

Deny beats allow.

**Per-packet evaluation (DECIDED):** policy rules (steps 2 to 4) are evaluated on every packet for the policy's ports, *before* the generic established-accept in step 5. This is what makes revocation immediate: once a set changes, the next packet from a revoked IP is dropped. Do **not** put `ct state established,related accept` at the top of the chain.

IPv4 and IPv6 use separate sets (`ipv4_addr` / `ipv6_addr`) with `flags interval` (no `auto-merge`, see D6). The renderer splits mixed lists automatically.

### Validation rules (semantic, beyond the JSON Schema)

- Every list referenced by a policy must exist in `lists`.
- An `allow_listed` policy with an empty or drastically shrunken allowlist is **rejected** unless explicitly overridden (empty allowlist means total lockout). Make the shrink threshold configurable (percent change vs. last applied).
- An empty denylist is allowed.
- Warn on `0.0.0.0/0` or `::/0` in a denylist.
- Reject any remote config that attempts to modify, override, or remove the safe list.
- Port ranges and protocols valid. Policy names unique.
- Run `nft -c -f` on the rendered ruleset before applying.

---

## 6. Failure behavior

**DECIDED: fail closed by default**, with an explicit option for fail open.

| Situation | Behavior |
|---|---|
| First boot, no config ever applied | Baseline: drop all inbound **except the safe list**. |
| Running, config source unreachable | Keep enforcing last-known-good. Report healthy-but-stale. |
| New config fails signature, hash, schema, semantic, or `nft -c` validation | Reject it, keep what's running, record and report the error. |
| Agent crashes or restarts | Kernel rules persist. Enforcement continues. |
| Host reboots | Load last-known-good from `state_dir` if present and valid. Otherwise baseline plus safe list. |
| `max_staleness` exceeded (optional, per policy) | Policy falls to its `on_failure` behavior. |

- `on_failure`: `"closed"` (default), `"closed_new"` (D25: drop new connections, keep established ones) or `"open"`, per policy.
- **Fail-open is only honored if the local agent config has `allow_fail_open: true`.** The remote document can request it but can never grant it. When active, log loudly and expose `enforcement: "open"` in `/status`.
- Remote config can always tighten, never loosen beyond what local config permits. **Scope (D25):** this holds for the settings the local config owns (safe list, `default_inbound`, fail-open, revocation methods, anti-rollback). Policies themselves are remote: a signed manifest can accept traffic on ports that the local config alone would drop (a `deny_listed` policy, an allow list of `0.0.0.0/0`). The signing key is a fleet-wide firewall key for every port outside the safe list.
- For a `deny_listed` policy, "closed" means the policy's ports are dropped when no list is available. Document this clearly, because it surprises people.

### Health semantics

- `/healthz` is unhealthy **only** when never configured (baseline-only state).
- Last-known-good with a stale source is **healthy but stale**: expose `stale_seconds` in `/status` and metrics. If every node went unhealthy during a source outage, an autoscaling group would replace the entire fleet at the worst time.

---

## 7. Startup sequence (Option 1)

(Amended by D8 and D25: `apply-baseline` and `run` load a valid last-known-good directly instead of the baseline; a `run` that finds last-known-good unusable keeps a kernel ruleset that carries the current safe list.)

1. **Baseline first.** Load a ruleset in `table inet nfsync`: drop-all-inbound plus the safe list, as **one atomic transaction**. There must never be a moment where management is locked out or where the host is fully open.
2. Resolve the local config (flags, env, file) and the safe list.
3. If a valid last-known-good exists on disk and the source is unavailable, apply last-known-good.
4. Otherwise fetch, verify signature, verify list hashes, validate (schema, semantic, `nft -c`).
5. Apply atomically, replacing the baseline. The safe list is **always injected ahead of everything** by the renderer.
6. Persist last-known-good to `state_dir`.
7. Enter the steady-state loop (`static` exits or idles, `pull` loops on interval with jitter).

The safe list is **not** a fallback that loads on failure. It is a permanent layer present in every ruleset the agent renders.

If the config source is addressed by DNS or a cloud endpoint with changing IPs, do not try to pin inbound source IPs. Rely on `ct state established,related accept` for outbound-initiated flows.

---

## 8. Revocation (dropping connections when an IP is blocked)

Triggered by the set diff: elements **added to deny sets** and elements **removed from allow sets**. Three layers, each independently configurable per policy:

1. **`rules`**: rule ordering from section 5. The next packet from a revoked IP is dropped. Always on.
2. **`conntrack`**: delete conntrack entries for the affected IPs/prefixes (both directions of the flow). Prefer `github.com/ti-mo/conntrack`. For prefix changes, dump entries and match against a prefix tree in Go, because CLI CIDR filtering support varies.
3. **`sockets`**: destroy local sockets so the app does not wait out TCP timeouts. Use `ss -K` or netlink `SOCK_DESTROY`. This requires `CONFIG_INET_DIAG_DESTROY`. **Detect support at startup** and fall back to layers 1 and 2 with a warning.

Safety rails for the kill path:

- Never kill flows matching the safe list or the agent's own config-source connection. (Implemented by skipping every host-initiated flow and the agent's own sockets, which covers the source connection.)
- **Blast-radius limit** (`max_kills`, and/or a percentage of the conntrack table). If exceeded, apply the block (layer 1) but skip the kill and flag it in status.
- Default `drop_established: true`, opt-out per policy (for long uploads/streams that prefer a graceful drain).
- Report counts of flows and sockets killed per apply in `/status` and metrics.
- Rollbacks do not resurrect killed connections (document this).

---

## 9. Applying changes safely

- Own **only** `table inet nfsync`. Never flush other tables. This lets us coexist with Docker, fail2ban, etc.
- Structure (chains, rules) is static and rarely changes. Dynamic data lives in **named sets**, so updating IP lists does not reload rules.
- Two apply paths:
  - **Structural change**: render the full ruleset as text, `nft -c -f` to validate, then `nft -f` (atomic transaction).
  - **Set-element sync**: compute added/removed elements from the diff and apply in a **single** `nft -f` batch so the set is never empty or partial.
- ~~Start by shelling out to `nft`~~ **See D2**: apply via netlink (`github.com/google/nftables`); nft text output kept for tests, dry runs and optional `nft -c`.
- Set an explicit `size` on sets. Test initial load time and memory with large lists on the smallest target instance type.
- **Rollback timer** for structural changes (and, opt-in, list-only changes: D25): apply, then run a self-check (is the kernel table intact? is the health endpoint answering? is the safe-list path intact? does the operator's command pass?). Revert to last-known-good if the check fails within N seconds. Reachability of the config source is deliberately **not** checked (D7). The built-in checks are local and cannot detect a remote lockout; only the operator's command can.
- Anti-rollback: reject a config whose `version` is lower than the last applied (unless forced locally).

---

## 10. CLI

```
nfsync run [--once] [--config /etc/nfsync/agent.json]   # long-running daemon (or single reconcile)
nfsync apply-baseline                                   # oneshot: baseline + safe list (early boot)
nfsync validate <config.json>                           # offline validation, path-specific errors
nfsync build  <project-dir>                             # normalize lists, compute hashes, emit manifest
nfsync diff   <old> <new>                               # added/removed entries per list (CI PR comments)
nfsync sign   <manifest> --key <ed25519-private-key>
nfsync publish <dir> --dest <s3://... | https://... | file://...>   # lists first, manifest last
nfsync compile <config.yaml>                            # YAML → canonical JSON (optional)
nfsync status                                           # query local /status
nfsync schema                                           # print JSON Schema
```

`build` responsibilities (keeps the agent simple):

- Parse, dedupe, sort, merge overlapping and adjacent CIDRs, split v4/v6.
- Reject malformed entries with file and line numbers.
- Safety warnings: `0.0.0.0/0` in a denylist, overlap with safe-list CIDRs, list size change greater than X% from the last published version.
- Third-party feeds (Spamhaus DROP, Tor exits, cloud ranges): **fetched and normalized in CI**, then republished as signed, hash-pinned lists. Hosts do not pull third-party feeds directly. A `feed` source type for small deployments without CI is optional later and needs sanity limits.

Intended CI flow: lists and policies live in git → PR runs `validate` and `diff` → merge runs `build`, `sign`, `publish`.

---

## 11. HTTP endpoints (agent)

- `GET /healthz`: 200 when a config (last-known-good or fresh) is enforced; 503 only when never configured.
- `GET /status`: JSON including: `config_version`, `section_hashes`, `applied_at`, `source_last_success`, `stale_seconds`, `enforcement` (`closed`|`open`), `last_error`, per-policy state, and revocation counters (flows/sockets killed in last apply).
- `GET /metrics` (Prometheus, later milestone).

Bind to localhost by default. If a load balancer must reach it, make the bind address configurable and add the LB source to the safe list.

---

## 12. Go implementation notes

- **Single static binary**: `CGO_ENABLED=0`, cross-compile `linux/amd64` and `linux/arm64`.
- Needs `CAP_NET_ADMIN` (plus `CAP_NET_BIND_SERVICE` if it ever manages privileged ports). Do not require full root where avoidable.
- Standard library where possible (`encoding/json`, `crypto/ed25519`, `net/netip` for IP/prefix handling).
- Suggested packages/dependencies:
  - `net/netip` for IP/CIDR parsing and prefix merging
  - `github.com/invopop/jsonschema` (schema generation) and a validator such as `github.com/santhosh-tekuri/jsonschema`
  - `github.com/ti-mo/conntrack` (revocation, later)
  - `github.com/google/nftables` (optional, later)
  - AWS SDK v2 (S3-compatible source) and a minimal Consul client (later)
- Suggested layout:

```
cmd/nfsync/            main, CLI wiring
internal/config/       agent config + remote config structs, schema generation
internal/source/       Source interface + file, http, s3, (consul)
internal/trigger/      static, pull (jitter), (watch)
internal/reconcile/    fetch → verify → validate → diff → apply orchestration
internal/render/       nftables ruleset rendering (text), list splitting/merging
internal/apply/        Applier interface + nftables impl, proxy handoff (proxyhandoff)
internal/proxy/        built-in proxy (nfsync proxy, D27)
internal/lists/        list parsing, normalization, hashing
internal/sign/         canonicalization + ed25519 verify/sign
internal/state/        last-known-good persistence, anti-rollback version
internal/revoke/       conntrack + socket kill paths with limits
internal/report/       /healthz, /status, metrics
internal/safelist/     merge env/file safe list, injection into renderer
schema/                generated JSON Schema (committed)
packaging/             systemd units, sample configs
```

---

## 13. Packaging (Option 1)

- Two units:
  - `nfsync-baseline.service`: `Type=oneshot`, runs `nfsync apply-baseline` very early, ordered `Before=` the protected service (and `network-pre.target` if appropriate). Closes the boot window even if the daemon is slow. `ConditionPathExists=/etc/nfsync/agent.json` (D25).
  - `nfsync.service`: runs `nfsync run`, `AmbientCapabilities=CAP_NET_ADMIN`, `Restart=always`. `Wants=` (not `Requires=`) the baseline unit (D25).
- Ship a sample `agent.json`, an example remote config, and the JSON Schema.
- Container image optional. Baking the binary plus baseline config into the AMI/image is the primary path.

---

## 14. Proxy mode (Option 2, later)

Same agent plus a proxy applier. Only for protected systems that cannot run the agent. **Implemented in M6; see D18; since 0.3.0 the proxy is built in, see D27** (user documentation: `docs/proxy-mode.md`; design: `docs/design/builtin-proxy.md`).

- Typical topology: NLB → ASG of nfsync proxy hosts → backends. Hosts are ephemeral and store nothing durable (last-known-good on local disk or tmpfs).
- ~~HAProxy for TCP/HTTP(S)~~ (superseded by D27): the **built-in proxy** `nfsync proxy`, a TCP proxy in the same binary run as its own unprivileged service; the agent hands it the compiled proxy stanza and lists. Config changes apply in place; binary upgrades hand the listening sockets to the new process.
- Use **Proxy Protocol v2** to pass real client IPs to backends if needed.
- NLB client IP preservation determines whether nftables sees real client IPs. If anything sits in front (ALB, CDN), IP filtering must use Proxy Protocol or `X-Forwarded-For` at L7 instead.
- NLB health check should pass only once the node has applied its config.
- Allow the LB health-check sources in the safe list.
- **UDP**: do not add Envoy just for UDP. Prefer, in order: NLB UDP listener straight to hosts with nftables filtering; nftables DNAT with `numgen`/`jhash` load balancing (reconciler removes dead backends); nginx `stream` if a userspace UDP proxy is needed.
- Schema gains a `proxy` stanza (listeners, backends), independently hashed from `filter`, in the same document and under the same signature.

---

## 15. Milestones

**M1: Option 1, minimal and shippable**
- Config structs, JSON Schema generation, strict parsing, `validate` CLI
- File and HTTP sources (ETag)
- Safe list (env + file, merged, local-only), baseline + safe list atomic load, `apply-baseline`
- Renderer for `allow_listed` / `deny_listed` / combined policies with the section-5 precedence
- Apply via `nft -c -f` then `nft -f`; own table only
- Last-known-good persistence and reload on restart
- `run --once`, `/healthz`, `/status`
- systemd units
- Unit tests for renderer and list parsing; integration test in a network namespace

**M2: Sync and pull**
- Pull trigger with jitter and conditional fetch
- Content-addressed list download, caching, sha256 verification
- Set-element diff sync in a single transaction
- S3-compatible source
- Semantic validators (empty allowlist, shrink threshold, safe-list conflicts)

**M3: Trust and safety**
- ed25519 signing and verification, anti-rollback version check
- Rollback timer with self-check
- `max_staleness`, per-policy `on_failure`, `allow_fail_open`
- `build`, `diff`, `sign`, `publish` CLI for CI

**M4: Revocation**
- Conntrack deletion, socket destroy (with capability detection), blast-radius limits, counters

**M5: Observability and watch**
- Prometheus metrics, Consul/watch trigger, optional element timeouts and expiry syntax

**M6: Proxy mode (Option 2)**
- HAProxy applier (replaced by the built-in proxy in 0.3.0, D27), `proxy` stanza, LB health semantics, UDP strategy

---

## 16. Testing requirements

- **Renderer**: golden-file tests for each mode, mixed v4/v6, combined allow+deny, precedence order, safe-list injection.
- **Validation**: table-driven tests for schema errors (with JSON paths), unknown fields, missing lists, empty allowlist, safe-list override attempts, newer `schema_version`, lower `version`.
- **Lists**: parser/normalizer tests (dedupe, merge adjacent, malformed lines with line numbers, gzip).
- **Integration** (Linux, run in a network namespace with `CAP_NET_ADMIN`; skip elsewhere):
  - baseline blocks inbound while safe list stays reachable
  - full ruleset applies atomically; invalid ruleset leaves the old one intact
  - **long-lived connection test** (e.g. held-open `nc`/`iperf3`) in **both modes**: adding an IP to a denylist or removing it from an allowlist drops traffic immediately. The rule ordering in section 5 underpins everything, so verify this first.
  - restart loads last-known-good and does not fall back to baseline
  - source outage keeps enforcing last-known-good and reports healthy-but-stale
- **Security**: a remote config that tries to remove the safe list, request fail-open without local permission, or arrive with a bad signature or hash must be rejected with no change to enforcement.

---

## 17. Open items (pick a default, document, flag in PR)

> Items 1, 2, 3 and the module path in 5 are resolved in section 18.

1. Exact canonicalization scheme for signing (RFC 8785 JCS preferred).
2. Whether `nft` shell-out or netlink is used for set-element sync in M2 (start with shell-out).
3. Default values: pull interval, jitter, rollback-timer duration, allowlist shrink threshold, `max_kills`.
4. Per-entry expiry syntax in list files.
5. Final project name (`nfsync` preferred) and module path.

---

## 18. Decisions log (2026-12-08)

These were settled after the first review. Where they conflict with earlier sections, **this section wins**; earlier sections carry a pointer here.

**D1. Platforms.** Ubuntu 20.04+, Debian 11+, Amazon Linux 2023+, AlmaLinux 8+, Rocky Linux 8+. Architectures `linux/amd64` and `linux/arm64`. Minimum kernel 4.18 (EL8). Hosts may run Docker or Kubernetes, and nfsync itself may run in a container (`--network host`, `CAP_NET_ADMIN`).

**D2. Backends.** The renderer produces a backend-neutral intermediate representation (IR: table, chains, rules, sets). Emitters:
- `nftables` (M1, primary): applied via **netlink** (`github.com/google/nftables`), so the static binary works without the `nft` userspace tool (minimal containers, AMIs without the package). Each apply is one netlink batch, which the kernel commits atomically.
- nft text: the same IR printed as an `nft -f` script. Used for golden-file tests, `nfsync render` (dry run), and as an extra `nft -c` check when `nft` is installed. Integration tests assert that the netlink-applied ruleset lists the same as the text emitter, so the two cannot drift.
- `iptables` (OPEN, later milestone): `iptables`/`ip6tables` + `ipset` for hosts where nftables cannot be used. Behind the same `Applier` interface. All D1 distros support nf_tables, so this is not on the M1 critical path.

**D3. Hook placement (Docker/Kubernetes coverage).** Filtering is done in a `prerouting` base chain at priority **-150** (after conntrack at -200, before DNAT at -100), scoped to `fib daddr type local`. Matching on the pre-DNAT destination means host services and ports published by Docker or kube-proxy (NodePort/hostPort) are filtered by the same rules on the port the client actually used. Traffic routed to other hosts or between containers is not touched. Policy rules additionally match `ct direction original`, so reply packets of outbound flows are never caught by a policy port.

**D4. Default inbound and essentials.** Local config gains `default_inbound`: `drop` (default; nfsync is the inbound firewall for locally destined traffic) or `accept` (only policy ports are filtered). Every rendered ruleset, including baseline, always accepts: loopback, ICMPv6 neighbor discovery / router advertisement / packet-too-big, ICMPv4 destination-unreachable / time-exceeded (PMTU), DHCPv4/DHCPv6 client replies, and `ct state established,related` (after policy rules, per section 5). Section 5 step 6 ("chain default policy: drop") is implemented as an explicit final `fib daddr type local drop` rule when `default_inbound` is `drop`; the base chain policy itself stays `accept` so non-local traffic is never affected.

**D5. Signing (moved into M1).** Detached signature over the **raw bytes** of `config.json`, published as `config.json.sig` (JSON: `{"key_id": "...", "sig": "<base64 ed25519>"}`). No canonicalization step, and nothing is parsed before the signature verifies. This resolves open item 1. The manifest gains:
- `expires` (RFC 3339): agent refuses a manifest past its expiry (prevents freeze/replay of a stale-but-valid manifest). Default set by `nfsync sign`: 7 days.
- `environment`: must equal the agent's local `environment`, so a manifest signed for one environment cannot be replayed in another.
- Local config `signing.public_keys` becomes a list of `{key_id, public_key}` so keys can be rotated.
- Anti-rollback (`version` monotonic) also moves to M1, since it is a few lines with the state store.

**D6. Set updates.** Lists are normalized and merged by `build` (and again defensively by the agent), so sets use `flags interval` **without** `auto-merge`. A set update is `flush set` + `add element` inside the same atomic batch, which avoids interval-deletion edge cases (small changes: deltas, see D17). **Superseded by D19:** a set a rule references is never flushed and refilled; every update is a delta or a staged rebuild. The element diff is still computed, for revocation (section 8) and reporting. Sets get an explicit `size`. Target scale: tens of thousands of entries per list; benchmark initial load on the smallest target instance.

**D7. Defaults (resolves open item 3).** Pull interval 60s, jitter 20% of interval, rollback-timer 30s, allowlist shrink threshold 50% (vs last applied), `max_kills` 5000, manifest `expires` 7 days. The rollback self-check does **not** treat "config source unreachable" as failure (it would revert good configs during source outages).

**D8. Boot.** `apply-baseline` loads last-known-good from `state_dir` if present and its signature, list hashes and environment check pass; otherwise baseline + safe list. (Expiry is not enforced for LKG at boot; staleness is handled by `max_staleness`.) The daemon re-verifies on start.

**D9. Drift detection.** In every trigger mode, the agent periodically (default 30s) checks that `table inet nfsync` exists and matches the last applied generation, and re-applies last-known-good if not (another tool may have run `nft flush ruleset`). Report drift events in `/status`.

**D10. Repository, licence, CI.**
- Source of truth: a private Gitea instance; `github.com/shadowdao/nfsync` is a push mirror (public from v0.1.0). Contributions arrive as GitHub pull requests and are merged through the Gitea repository (CONTRIBUTING.md).
- Go module path: `github.com/shadowdao/nfsync` (resolves open item 5's module path).
- Licence: Apache-2.0.
- CI on Gitea Actions: `runs-on: ephemeral` (amd64 LXC runners, Docker available) and `runs-on: arm64` (Raspberry Pi 4 runner). Unit tests on both. Integration tests run inside a disposable Docker container with `CAP_NET_ADMIN` (+ `CAP_SYS_ADMIN` for extra network namespaces), skipped when unavailable.
- Release artifacts (later): static binaries for both architectures, `.deb`/`.rpm` with systemd units, checksums, signatures.

**D11. Validation additions.** Reject two policies that claim the same protocol/port (no implicit precedence between policies). JSONC is accepted by `validate`/`build`/`compile` only; the agent consumes strict JSON.

**D12. M2 decisions (2026-12-08).**
- S3-compatible source (`s3://bucket/prefix/`) uses aws-sdk-go-v2 with the SDK default credential chain only (env, shared config/profile, EC2 instance role, ECS task role, web identity). Optional `region`, `endpoint` (R2/MinIO), `path_style`, `profile` in `source`. Cost: about +3.7 MB on the static binary (amd64 12.7 MB total).
- Per-list `source` overrides accept `http(s)://`, `s3://`, and local paths. A signed manifest may point a list at a local path only when the agent's own source is a file source, so a remote document cannot make the agent read arbitrary local files. s3 overrides inherit region/endpoint/path-style/profile from the main source when it is also s3.
- `/status` reports per-list prefix counts with added/removed counts for each list's last change, and `last_apply_mode` (`full` | `elements` | `noop`).
- Deny-list entries overlapping safe-list sources produce warnings; the safe list wins for the overlap.
- MinIO is no longer published as a Docker image; `make s3-integration` builds it from source at a pinned version.
- CI: amd64 (`ephemeral`) tests gate the build; arm64 (`arm64`, a Raspberry Pi 4 running one job at a time) runs in parallel without blocking.

**D13. M3 decisions (2026-12-08).**
- Rollback timer: after a structural change from a newly fetched manifest (not element-only updates, not last-known-good at boot, not staleness fallbacks), checks run every `rollback.check_interval` (5s) for `rollback.window` (30s; `0s` disables): kernel table matches, safe-list rules present, `/healthz` answers (daemon only), optional `rollback.command` (argv, no shell, `rollback.command_timeout` 10s). The config source is never checked (D7). Failure restores exactly the previous ruleset, does not persist, records `rollbacks`/`last_rollback` in `/status`, and rejects that manifest's sha256 in memory until a different manifest is published (a restart retries it once). Shutdown during the window also reverts, without rejecting, so the kernel always matches what is persisted. `run --once` honours the window.
- `nfsync build` reads a project directory (`nfsync.project.json`, JSONC) and writes a reproducible release (byte-identical for the same inputs, `--version` and `--now`); list parsing is strict by default. Warnings: deny-all prefixes, deny/safe-list overlap (`--agent-config`), list size change above `--max-change-percent` vs `--previous`; a version not greater than `--previous` is an error. `--fail-on-warning` for CI.
- `nfsync diff` compares releases (dirs or source URLs) as text, Markdown (PR comments) or JSON; version/expiry changes alone are not "changes" for `--exit-code`.
- `nfsync publish` verifies the release (and the signature with `--public-key`/`--agent-config`), then uploads lists, signature, manifest, skipping unchanged objects; targets `file://`, `s3://` (Cache-Control per object kind) and `https://` (HTTP PUT, WebDAV MKCOL for missing folders). It never deletes old lists.

**D14. M4 revocation decisions (2026-12-08).**
- Which flows to kill is decided per flow, not by diffing prefixes: the flow's remote address is evaluated against the previous and the new state in ruleset order (safe list, failed states, deny, allow, mode default; unpoliced ports count as accepted). Revoke only when it was not dropped before and is dropped now. This handles split/merged prefixes, new policies and failed-closed transitions uniformly; removing an allow entry in a `deny_listed` policy never revokes, and nothing is revoked over a baseline or at boot.
- Candidates: conntrack entries (TCP/UDP) whose original destination is local and original source is not, matched on the original (pre-DNAT) destination port; TCP sockets with a non-local peer on a port that has a listener (inbound), excluding LISTEN/TIME_WAIT and sockets owned by the agent itself. UDP sockets are never destroyed (server sockets are shared). Outbound flows, including the agent's source connection, are never candidates.
- Timing with the rollback timer (D13): element-only/no-op applies revoke immediately; structural changes revoke after the window passes; rolled-back changes never revoke. Staleness transitions revoke on the re-enforce step. Rules drop the traffic in all cases from the moment of apply.
- Limits: per-policy `max_kills` (default 5000) and local `revocation.max_conntrack_percent` (default 20, never limiting fewer than 100 flows); over a limit the kill is skipped for that policy and flagged. Methods are local ∩ manifest (remote can only narrow). Capabilities are probed at startup (ctnetlink stats; a real SOCK_DESTROY on a throwaway loopback connection) and missing layers fall back with a warning.
- Datapath proof: a probe address in both of two alternating 50k-element deny lists sent ~240k packets across element and full updates with zero delivered (TestDatapathNeverOpensDuringUpdates).

**D15. M5 decisions (2026-12-08).**
- Distribution follows Terraform: one static binary per platform in `nfsync_<version>_linux_<arch>.zip` plus `nfsync_<version>_SHA256SUMS`, built reproducibly by `scripts/dist.sh`. OS packages are optional extras, not the primary artifact.
- Metrics: `/metrics` on the status listener, Prometheus text format 0.0.4, written without client_golang. Missing timestamps are omitted rather than reported as 0. The Reporter is the single source of truth; every kernel apply goes through one function that times it. Per-rule kernel counters are deferred (needs a rules-only read).
- Consul: `consul://` / `consul+https://` URLs for source, publish and diff. Tokens only from a token file or the standard `CONSUL_HTTP_TOKEN*` env vars, never inline. Publish writes lists first, then signature and manifest in one transaction with check-and-set on the manifest. Lists over 512 KiB must use per-list http/s3 sources.
- `trigger.type: watch` requires a source implementing `source.Watcher` (Consul today); with another source it is a validation error, never a silent `pull`. A periodic reconcile still runs at least every `trigger.interval`. A "no change" wake-up counts as source contact only when the index equals the applied manifest's.
- Element sync plans against the last ruleset this process wrote when the kernel's generation marker matches it (no table read-back); otherwise it reads the table. The drift check compares set elements, not counts, and forces a read-back plan after drift. (The "most elements changed → full replace" fallback first introduced here is off by default since D16: a full replace is never cheaper.)
- Per-entry expiry: `# expires=<RFC3339>` in list files. Builds drop already-expired entries with a warning and warn when an allow_listed policy has only expiring allow entries. The agent drops expired entries on every pass, counts only unexpired entries for the empty and shrink checks, and gives the rest kernel per-element timeouts (`flags interval,timeout`; the flag is structural), so they expire even with the agent down. If a kernel refuses timeouts, expiry falls back to the agent. Kernel/agent expiry comparisons use a 2 s tolerance to avoid apply churn.

**D16. Full replace never references a set created in the same transaction (2026-12-08).**
- Found by TestDatapathNeverOpensDuringUpdates in CI: on kernels 6.18 (Pi) and 7.0 (Proxmox), a full replace let 3–43% of an always-denied address's packets through while it was in flight; 7.3 never did. TestDiagLeak isolated the cause: a rule added in the same transaction as the named set it looks up does not match for a while after the commit (as if the set were empty), with a window that grows with set size. Refilling an existing set (flush + add), re-adding rules that reference existing sets, and rules' small anonymous sets (ports, ICMP types) never leaked; neither did deleting and re-creating the table's hook, which an earlier fix attempt removed (still kept: the table and an unchanged base chain are never deleted).
- A full replace is now: (1) create the sets that don't exist yet, with their elements, in their own transaction; (2) flush all chains, refill existing sets in place (since D19: update them by delta, or rebuild them staged), delete what is no longer wanted, add chains and rules. A set whose properties changed (size class, timeout flag, comment) is rebuilt under a staging name (`<name>__stage`) and then under its final name, four transactions in all. Every committed state enforces either the old or the new ruleset.
- Sets and chains are compared by name, not position (the kernel lists them in creation order).
- The ≥50% "most elements changed" fallback is off by default (`ElementSyncMaxChangePercent` 100): a full replace refills sets like the element path and re-adds every rule, so it is never cheaper.
- Kernels not tested: 4.18 (RHEL 8 family), 5.14 (RHEL 9), 6.1 (Debian 12, AL2023), 6.8 (Ubuntu 24.04). TestDiagLeak (`NFSYNC_IT_RUN=TestDiagLeak make integration`) reports per transaction shape whether a kernel shows the behaviour.

**D17. Element updates write only what changed (2026-12-08).** Supersedes D6's "flush and refill" for small changes. **Amended by D19:** the flush-and-refill fallbacks below are gone (deltas of any size; a staged rebuild where no delta is possible), and `RefilledSets` is now `RebuiltSets`.
- A changed set is written as a delta in the element path's single transaction: delete the intervals that disappear, then add the new ones. Intervals are compared at the kernel-element level (exact start and end elements; one interval per prefix as nfsync writes them, or as read back from the kernel), so an interval whose bounds or per-element expiry changed (beyond the 2 s tolerance of D15) is deleted and re-added; unchanged intervals are not touched. nft's leading end element at the zero key is added or deleted as needed. The generation re-check before send, the marker update, memory planning (D15) and drift handling are unchanged.
- Flush and refill (D6) remains for: deletes + adds above the set's new interval count (then refilling is no more work; measured on 7.3/amd64 with 50k elements, a 50k-interval delta takes ~60 ms vs ~80 ms for a refill, so the threshold is conservative); sets with elements that expired, expire within 10 s, or expired recently without being flushed, and kernel read-backs showing uncollected timed-out elements (a delete would not find such an element, an add would collide with it); and a delta the kernel rejects (e.g. ENOENT for an element removed by hand behind the marker): the same plan is re-sent with every changed set refilled, and `Reason` says so.
- Stats: `ElementsWritten` counts intervals written (adds + deletes for a delta; every prefix for a refilled set or a full replace); `ElementsDeleted` the deleted part; `RefilledSets` names the sets that were refilled. Mode stays `elements`.
- Datapath: deletes and adds in one transaction are generation-masked like flush + add. On 7.3, zero packets from the always-denied address C got through in TestDiagLeak shape J (raw netlink delete+add of intervals sharing boundary keys with C's, ~11,000 updates) and K (nfsync deltas, C's covering interval changing shape, ~470 updates), or in TestDatapathNeverOpensDuringUpdates "small deltas" (C's /32 re-added with a new expiry, merged into a /31 and a /30, split again, in a 50k set; 650–850 updates per 15 s run).
- Timing (amd64, 7.3, 50k v4 + 10k v6, on a busy shared host): one prefix removed, added or replaced 13–22 ms per Apply (was 80–90 ms); one /32 cut out of a /16 (1 delete, 16 adds) 14–28 ms; with two readers dumping the set continuously, a one-prefix change takes ~19 ms where a refill takes 6–25 s. What remains is mostly fixed per-apply cost (fingerprint and planning, ~3 ms) and the kernel's commit, which is O(set size) for interval sets on this kernel (~0.7 ms warm, several ms with cold caches), whatever the delta size.
- Kernel acceptance of deleting and re-adding the same or overlapping intervals in one batch is verified on 7.3 (TestElementDeltaKernelShapes, TestElementDeltaKernelMismatch). Older kernels (4.18–6.8, not tested) may have interval-set quirks here; a rejected delta costs one failed batch and falls back to a refill, still one transaction. CI on 6.18 (arm64) and 7.0 runs the same tests.

**D18. M6 proxy mode decisions (2026-12-08).**
- `mode: "proxy"` runs the nftables filter exactly as in filter mode (the proxy host protects itself and, with NLB client IP preservation, filters clients by IP on the listener ports) **plus** an HAProxy applier (`internal/apply/haproxy`) driven by the manifest's `proxy` stanza. In filter mode a proxy stanza is ignored and reported (`/status` `proxy.ignored`), never an error. In proxy mode a new manifest **without** a proxy stanza is rejected (most likely a manifest meant for other hosts); a last-known-good without one still enforces its filter.
- Manifest `proxy` stanza (additive, `section_hashes.proxy`, same signature): `listeners` (`name`, `port`, optional `address` (`"::"` = dual stack), `mode` `tcp` only — `http`/`udp` rejected with an explanation naming the path, UDP with the section-14 strategy —, `backend`, optional `accept_proxy`, `allow`/`deny` names from `filter.lists`), `backends` (`name`, `servers` [{`name`, `address` host:port, IP or DNS name}], `balance` roundrobin|leastconn|source, `health_check` TCP connect, defaults inter 2s fall 3 rise 2, `send_proxy_v2`), `timeouts` (connect 5s, client 10m, server 10m). Validation: unique names, unique port per bind address (wildcards conflict), backend and list references, server addresses, at least one listener (HAProxy refuses to start without one); warnings for a listener port not covered by any filter policy, `accept_proxy` without lists, unused backends; an empty listener allow list is rejected like an empty `allow_listed` policy, and listener allow lists count for the shrink check.
- Source filtering is nftables (filter policies on the listener ports) by default. With `accept_proxy` the kernel sees only the upstream LB, so the listener's lists are enforced by HAProxy: same list content written as pattern files (`lists/<name>.acl`, expired entries left out) matched with `src -f`, deny first, then (if any allow list) everything else rejected. The rules are `tcp-request session reject`, not `tcp-request connection`: connection rules run before the PROXY header is parsed and would see the LB's address.
- Rendering is deterministic with no version or timestamp in the output, so an unchanged stanza and lists are a no-op (no validation, no reload). Files live in `proxy.config_dir` (default `/etc/haproxy/nfsync`): `cfg-<sha256>/` per rendered config, `current` an atomically renamed symlink to it, the previous directory kept for rollback, older ones pruned; HAProxy runs with `-f <config_dir>/current/haproxy.cfg`, and the config sets `default-path config` (HAProxy 2.4+) so a staged copy validates against its own ACL files. Apply: stage → `haproxy -c -f` → swap → `proxy.reload_command` (argv, default `systemctl reload-or-restart haproxy` rather than `reload`, so the first apply also starts an HAProxy that could not start at boot without a config) → every listener accepts a TCP connection within `proxy.check_timeout` (10s). A validation failure changes nothing; a failure after the swap restores the previous directory and reloads again (on a first apply the failed config is removed).
- Reconcile order: render and validate nftables, render and `haproxy -c` the proxy config, apply nftables, apply HAProxy. A manifest is applied only if both succeed. If HAProxy fails after nftables changed, the nftables change is rolled back with the existing rollback machinery (previous ruleset re-applied, manifest not persisted, `rollbacks`/`last_rollback`, sha256 rejected in memory until a different manifest is published). Keeping the new nftables rules with the old proxy config was rejected: filter and proxy stanzas are reviewed and signed as one change (a listener and the policy opening its port; shared lists). A rollback-timer revert of a structural change also restores the previous proxy config. Re-enforcing the current config and loading last-known-good never let a proxy problem block the filter (no fallback to the baseline because e.g. backend DNS isn't ready at boot): nftables is applied, the proxy error reported, and the proxy retried every pass.
- Last-known-good: `nfsync run` restores both (an unchanged rendered config is a no-op, so a restart does not reload HAProxy). `apply-baseline` (early boot) and the baseline never touch HAProxy: it starts from the files of the last apply still in `config_dir`, and `run` re-applies if they differ.
- Health: `/healthz` is 200 only when a config is enforced and, in proxy mode, HAProxy serves a config rendered by the agent (`proxy.applied`); stale stays healthy (section 6). `/status` `proxy`: enabled/ignored, applied, config_version, section_sha256, config_hash, config_path, applied_at, listeners, last_reload(+result), last_error (kept until a different config is applied). Metrics: `nfsync_proxy_applied`, `nfsync_proxy_config_version`, `nfsync_proxy_listeners`, `nfsync_proxy_reload_total{result}`, `nfsync_proxy_last_reload_timestamp_seconds`, `nfsync_proxy_last_error_timestamp_seconds`.
- UDP: no userspace UDP proxy; listeners with `mode: "udp"` are rejected. Strategy per section 14: an LB UDP listener straight to the hosts (filtered by nftables where the agent runs), nftables DNAT (`numgen`/`jhash`) as a possible later option.
- Authoring: `nfsync build` passes the project's `proxy` through (validated, project-file paths); `nfsync render --proxy` prints `haproxy.cfg` and the ACL files; `nfsync diff` reports listener, backend and timeout changes field by field and counts them for `--exit-code`.
- Tests: renderer goldens validated against HAProxy 3.2.28; applier with fake `haproxy`/reload scripts; reconcile with a fake proxy applier; `make proxy-integration` (real nfsync, HAProxy and nftables in containers: traffic, nftables deny on the listener port, PROXY v2 ACLs, backend switch with ~200 connections across the reload and none failed, `haproxy -c` rejection, restart without reload, `/healthz` 503 → 200).
- Open: HAProxy logging is not configured by the renderer; no HTTP mode; drift of the files inside `config_dir` (as opposed to the `current` link) is not detected; with signal/systemd reloads a master that fails to load a config that passed `haproxy -c` keeps the old workers unnoticed (the master CLI reload reports it).

**D19. No set a rule references is ever flushed and refilled (2026-12-08).** Amends D6, D16 and D17. **Amended by D21:** on kernels before 5.0 element deltas are not used on such sets either; changed sets are rebuilt staged. **Amended by D22:** on every kernel, a delta whose deleted and added intervals overlap (including an expiry change) is replaced by a staged rebuild of that set; the "same-key delete + re-add is kept" bullet below no longer holds.
- Found by TestDatapathNeverOpensDuringUpdates on AWS instances (amd64 and arm64): on 5.14 (EL9), 6.1 (Debian 12), 6.8 (Ubuntu 22.04) and 6.12 (Debian 13), the always-denied address C got ~4.5% of its packets through during the "element updates" and "full replaces" subtests, both of which flushed the in-use 50k-element deny set and refilled it in one transaction. TestDiagLeak, C delivered per 8 s of updates:

  | shape (TestDiagLeak) | 5.14 / 6.1 / 6.8 / 6.12 | 6.18 / 7.0 | 7.3 |
  |---|---|---|---|
  | A flush set + add elements | leaks (855 on 6.12) | 0 | 0 |
  | B rules re-added, set flushed + refilled | leaks (892 on 6.12) | 0 | 0 |
  | C rules re-added, same set, same elements | 0 | 0 | 0 |
  | D/E/F rule looks up a set created in the same transaction | 0 | leaks (D16) | 0 |
  | G set created and filled in its own transaction, then rules switched + old set deleted | 0 | 0 | 0 |
  | H/I jump rule replaced | 0 | 0 | 0 |
  | J/K element deltas next to C (raw netlink / nfsync), boundary keys shared with C's interval | 0 | 0 | 0 |

  Only deltas (J, K) and the staged rebuild (G) are clean on every kernel measured. Hypothesis (not proven): before 6.18, interval sets (rbtree backend) are updated in place during the commit, and while every key exists twice (inactive old element, new element of the next generation), datapath lookups can miss the interval holding the address.
- Decision: the element path writes every changed set as a delta (delete the intervals that disappear, add the new ones), whatever its size; D17's "delta larger than the set → refill" threshold is gone. Where no delta is possible the set is **rebuilt** with D16's staged mechanism (`<name>__stage` created and filled in its own transaction, rules switched to it and the old set deleted in the next, then the same under the final name; four transactions, a full replace, so `Mode` is `full` and rule counters reset): elements that expired, expire within 10 s, or expired recently without being collected (a delete would not find such an element and an add of its key would be silently ignored or collide; a set created afresh holds neither); a kernel read-back showing uncollected timed-out elements; a delta the kernel rejects (e.g. ENOENT for an element removed by hand). Emptying a set deletes its intervals instead of flushing it.
- Full replace (D16 step 2): a kept set (same properties) is updated by delta in the swap transaction, or not written at all if its elements are unchanged; the delta is planned against the state the element path's plan read (memory or kernel; with `DisableElementSync` the table state is still read for this), and only while the ruleset generation has not moved (checked before each transaction that writes a delta). A set whose contents are not known (no plan, a stale one), whose delta is impossible, or whose properties changed is rebuilt staged. A delta rejected with ENOENT, or a generation race, restarts the replace with every kept set rebuilt. D16's rule stands: no rule ever looks up a set created in the same transaction. A replace whose swap fails deletes the sets its first transaction created, so a failed replace leaves the table as it was.
- Same-key delete + re-add in one batch (an expiry change: the interval is deleted and added again with its new timeout) is kept: TestDatapathNeverOpensDuringUpdates "small deltas" (C's own /32 re-added with a new expiry; its interval's end key deleted and re-added as it is merged into a /31 and /30 and split again) and TestDiagLeak J (~11,000 updates sharing boundary keys with C's interval) delivered 0 on every kernel, while routing every expiry change to a staged rebuild would make a routine update a four-transaction full replace.
- Stats: `ApplyStats.RefilledSets` is renamed `RebuiltSets` (existing sets a full replace rebuilt under a staging name; always nil for `elements`). For `full`, `SetsChanged`/`ChangedSets` now name only the sets written (created, rebuilt or delta-updated), `ElementsWritten` counts a delta's intervals and a rebuilt set twice, and `ElementsDeleted` covers deltas in a full replace too. Neither `/status` nor `/metrics` exposed these, so nothing outside the applier changes.
- Timing (7.3/amd64, 50k v4 + 10k v6, TestElementSyncTiming, busy shared host, two runs each, before → after): one prefix removed 20–24 → 19–20 ms; 5,000 prefixes replaced 27–30 → 26–38 ms; 25,001 replaced (refill → delta of 50,002 intervals) 82–86 → 70–77 ms; every prefix of both sets replaced (refill → delta of 120,000 intervals) 107–113 → 148–163 ms; full replace with one prefix changed 104–116 → 14–17 ms (sets no longer rewritten), with 5,000 replaced 104–106 → 29–35 ms, with every prefix replaced 107–108 → 155–159 ms. A full replace with `DisableElementSync` whose memory is stale now reads the table first (~225 ms of ~250 ms).
- Tests: the fake kernel records any transaction that flushes a set a committed rule looks up, or deletes all of its elements and adds them back, and TestMain fails the package's tests if any fake kernel recorded one (or a same-transaction lookup, D16). TestDatapathNeverOpensDuringUpdates "element updates" (delta of ~100k intervals per update) and "full replaces" (rules re-added + kept set delta) assert 0 packets from C. TestDiagLeak keeps A and B as kernel diagnostics and adds L (nfsync delta replacing every element but C) and M (full replace with kept-set delta).
- Not yet measured on 5.14–6.12: the large deltas (TestDiagLeak L, "element updates") and the full replace with a kept-set delta (M, "full replaces"); J and K covered only small deltas there.

**D20. EL8 (kernel 4.18) compatibility (2026-12-08).** Amends D1 (minimum kernel stays 4.18) and the read path (Applier.Current, Generation, element-update planning).
- Root cause of the EL8 failures: multi-dump reads are bracketed by NFT_MSG_GETGEN, preceded by a commit barrier, a batch that only takes the nftables commit lock so that a transaction being committed has finished (nf_tables_commit applies set element deletions before it bumps the generation). The barrier was an empty batch (BEGIN, END). Mainline since 5.x returns early from nf_tables_commit for an empty transaction; 4.18 has no such shortcut (upstream v4.18 nf_tables_commit bumps base_seq unconditionally), so every empty batch was a real commit. Measured on Rocky 8 (4.18.0-553): generation 1 → 2 → 3 → 4 across three empty batches; on Debian 12 (6.1) it stays 1. Every read therefore saw the generation move between its own barriers and gave up with "ruleset kept changing while reading it": element sync always fell back to a full replace, Generation/Current failed (drift check, the self-check after a structural apply, hence the e2e rollback), and the element path's pre-send generation check could never match.
- Fix: the barrier must take the commit lock without committing or aborting anything. It is now a batch whose BEGIN carries a generation ID (NFNL_BATCH_GENID) that does not match the kernel's: nfnetlink takes the commit lock (nfnl lock on 4.18, commit mutex since), sees the mismatch and rejects the batch with ERESTART before processing any message (the check `nft` relies on for its own batches; present since before 4.18). Measured (generation before → after one barrier; cost per barrier): Rocky 8 amd64 52 → 52, 28 µs; Rocky 8 arm64 52 → 52, 29 µs; Debian 12 1 → 1, 28 µs; 7.3 1 → 1, 18 µs. Rejected alternatives: the empty batch (4.18: 1 → 2, i.e. a commit); a batch made to fail inside (no bump, but the abort path waits for an RCU grace period: 6 ms on 4.18/amd64, 42 ms on 4.18/arm64, 16 ms on 6.1, 8.7 ms on 7.3; an intermediate version used it and made every apply 20–30 ms slower).
- Barrier placement: all kernels bump the generation before applying a transaction, except that mainline (since about 6.2) applies set element updates (nft_set_commit_update) before the bump. RulesetGen therefore reads NFT_MSG_GETGEN between two barriers: the one before covers mainline's pre-bump updates (a read after a dump waits for that commit and sees its bump), the one after covers bump-first kernels (a read taken during a commit already has the new value, and the dumps that follow wait until the commit is complete). One primitive is thus correct before a set of dumps, after it, and for the element path's check right before it sends a batch; no kernel detection is needed.
- Timings (no-op Apply of a sample ruleset / Generation / RulesetGen, 50 iterations, 7.3 local, a busy shared host, four alternating runs): original empty-batch barrier 0.25–0.40 ms / 0.14–0.24 ms / 24–87 µs; now 0.38–0.58 ms / 0.26–0.42 ms / 60–98 µs (two barriers and three short-lived sockets per read instead of one). On 4.18 a read costs the same as elsewhere (TestLargeSets Generation: see the verification runs).
- Other EL8 findings, no code change needed: per-element timeouts on interval sets, conntrack and socket revocation all work on EL8's 4.18 (backports). The kernel rejects bad rulesets with the same errnos as newer kernels (ENOENT, EINVAL, ENFILE, EMLINK) but without extended-ack messages, so tests assert the errno, not the text. 4.18 counts an interval's end element against a set's `size` (n prefixes need 2n+1); `render.SetSize` (4n, power of two) already covers that, but the hand-written `nft -f` scripts in TestDiagLeak used `size 65536` for 50,000 prefixes: on 4.18 every element message failed with ENFILE, and the error acks, each echoing its ~64 KiB request, overran nft's receive buffer, which nft reported as "No buffer space available".
- EL8's interval backend can reject a valid element delta with ENOTEMPTY ("overlap") depending on the set's history: in TestElementSyncTiming, a 500-prefix delta (each /24 replaced by its adjacent neighbour) planned against a table whose read-back exactly matched the intended state was rejected after earlier deltas had added and removed a /16 nearby, while the same delta (k = 1 to 5,000) applied cleanly on a table without that history. This matches the pre-6.2 rbtree overlap check that EL8 backports (mainline replaced it in 6.2; Debian 12's 6.1 and later do not show it). The applier's existing fallback handles it correctly: the set is rebuilt staged (D19), the reason names the kernel error, and TestDatapathNeverOpensDuringUpdates delivers 0 packets from C on 4.18. The full replace path (D19) restarted only on ENOENT, so on 4.18 the same false overlap in a kept-set delta made Apply fail outright ("full replace: 5000 v4 prefixes replaced"); it now restarts rebuilding every kept set on ENOTEMPTY too (replace.go). TestElementSyncTiming accepts either fallback on 4.x kernels only.
- Open on 4.18: TestDatapathNeverOpensDuringUpdates "small deltas" (~670 updates of ~20 ms each, 15 s) let 1–2 of ~25,000 always-denied packets through in 3 of 6 runs on EL8 (amd64: 2, 0, 1; arm64: 2, 0, 0), always during an apply; every other mode, and every TestDiagLeak shape from C onwards (including J, K, L, M), delivered 0; Debian 12 (6.1) and 7.3 delivered 0 in every run here. Consistent with the packet-path rbtree lookup stepping over elements that are part of an uncommitted transaction (fixed upstream by "nft_set_rbtree: skip elements in transaction from packet path"), which EL8's 4.18 appears to lack. D19's "0 on every kernel" for same-key delete + re-add deltas does not hold on EL8; decided in D21: kernels before 5.0 rebuild changed sets instead of writing deltas.
- Test harness: right after a veth pair comes up, the end brought up first has its qdisc attached asynchronously by linkwatch (noop qdisc until then); a dial in that window loses the server's ARP reply and needs the 1 s ARP retry, longer than the 700 ms dial timeout. This was the Debian 12 TestTrafficBaselineAndPolicies / TestLongLivedConnectionRevoked failure, and it happens on 4.18 too: 6/30 (Debian 12) and 1/30 (Rocky 8) fresh topologies failed their first dial without a wait (client TCP OutSegs=1, server InSegs=0), 0/30 with it. newTopology now waits until both ends are UP with a real qdisc.

**D21. Kernels before 5.0 rebuild changed sets instead of writing element deltas (2026-12-08).** Amends D19 (and D17) for those kernels. Extended by D22 (overlap rule on every kernel; intermediate states of a staged rebuild).
- Finding (D20's open item): on EL8 (Rocky 8, 4.18), TestDatapathNeverOpensDuringUpdates "small deltas" let 1–2 of ~25,000 packets from the always-denied address C through in 3 of 6 runs (amd64: 2, 0, 1; arm64: 2, 0, 0), always while an apply was in flight. Every other mode and every TestDiagLeak shape delivered 0 there, and 5.14–7.3 always delivered 0. Hypothesis (not proven): EL8's 4.18 lacks "nft_set_rbtree: skip elements in transaction from packet path", so a datapath lookup can step onto the inactive/next-generation elements a delta leaves next to C's interval during the commit.
- Decision (user): on kernels older than 5.0 no element is ever added to or deleted from a set a rule references. Every changed set is rebuilt with D16's staged mechanism (TestDiagLeak G, clean on every kernel): in the element path (reported as `Mode` `full`, `RebuiltSets` naming the sets, `Reason` "kernel <release> < 5.0: element deltas not leak-safe, rebuilding \"<set>\""), and in a full replace (kept sets whose elements changed are rebuilt instead of updated in the swap transaction). Sets whose elements did not change are not touched, a marker-only change stays an element update, and an unchanged ruleset stays a no-op, so drift checks and reconcile passes do not churn. Kernels 5.0 and later keep D19's deltas.
- The kernel release is read once (`uname`) when the Applier is created; `Options.KernelRelease` overrides it for tests (it is not a configuration setting). A release that does not parse counts as older (the rebuild is safe everywhere).
- Expiring elements: a rebuilt set is created with the same per-element timeouts as any created set; an element expiring is still a marker-only update (the kernel removed it), not a rebuild.
- Cost: a rebuild is four transactions and re-adds every rule (rule counters reset). Forced on 7.3/amd64 (TestElementSyncTiming, 50k v4 + 10k v6): one v4 prefix changed 134–139 ms (100k intervals written: the set under its staging name, then under its final name), one v4 and one v6 prefix 161 ms, every prefix of both sets 162 ms, unchanged 3.6 ms (no-op); the same changes as deltas take ~20 ms (one prefix) to ~150 ms (every prefix). TestDatapathNeverOpensDuringUpdates with the 4.18 policy forced (NFSYNC_IT_KERNEL_RELEASE=4.18.0): C delivered 0 in all four subtests, about 100 rebuilds per 15 s subtest.
- Tests: the fake kernel's `noLiveWrites` mode records any element written to a set a committed rule looks up (and TestMain fails the run); unit tests on a simulated 4.18 cover rebuild counts, untouched unchanged sets, no-op/marker-only passes, expiring elements and 150 random updates. Integration tests of delta mechanics (shapes, mismatch, timings, readers, TestDiagLeak K/L/M) pin `KernelRelease` so they keep testing deltas on 4.18; tests of default behaviour accept the rebuild on 4.x only.

**D22. No delta deletes and adds overlapping intervals; staged rebuilds are visible to other readers (2026-12-08).** Amends D19 and D21.
- Finding: on the AWS matrix after D21, TestDatapathNeverOpensDuringUpdates "small deltas" let 1 of ~26,000 packets from the always-denied address C through on Debian 12 (6.1, amd64) and Ubuntu 22.04 (6.8, amd64 and arm64), once per run, during an apply. Every update of that subtest deleted C's covering interval and added a reshaped one (its /32 re-added with a new expiry, merged into a /31 or /30, split again). D19's "same-key delete + re-add is safe" rested on runs where it happened to deliver 0. Hypothesis (not proven): the same packet-path rbtree behaviour as D21, rarer on these kernels: a lookup during the commit can miss both the old interval (being deleted) and the new one (not yet active) for an address both cover.
- Decision (user): on every kernel, a set's delta is used only if none of its deleted intervals overlaps (shares an address with) any of its added intervals. Otherwise that set is rebuilt with D16's staged mechanism (reported like D19's rebuilds: `Mode` `full`, `RebuiltSets`, four transactions, rule counters reset, `Reason` "set \"<set>\" rebuilt: delta deletes <range> and adds <range>, which overlap (D22)"). This covers expiry changes (the interval deleted and re-added with its new timeout) and any merge, split, widening or narrowing of a range. Deltas that only add, only remove, or add and remove disjoint intervals are kept; intervals that merely touch (one ends where the other begins, sharing a boundary key, as TestDiagLeak J's neighbours do) do not overlap. Only an address covered by both the old and the new contents can lose coverage mid-commit in this way, and such addresses exist only where intervals overlap. The check is made on the intervals actually deleted and added (memory plan: prefixes and their expiries; kernel plan: the intervals read back), in the element path and for a kept set in a full replace. An unchanged expiry never triggers it (unchanged ruleset: no-op; an element expiring: marker-only update), so drift checks and reconcile passes do not rebuild.
- Cost: how often realistic updates hit the rule (simulated on normalized lists, lists.NormalizeEntries, 300 updates each). Lists of /32s spread over the IPv4 unicast space, 50,000 entries: 0% of updates with 1 added + 1 removed, 0.7% with 50 + 50, 7% with 500 + 500 (an added address next to a listed one merges into a sibling prefix). Clustered, 50,000 /32s in 200 /16s: 0.3% (1 + 1), 31% (50 + 50). Dense, 50,000 /32s in 20 /16s: 6.7% (1 + 1), 97% (50 + 50). 1,000 /32s in one /16: 6% (1 + 1). Expiring entries (5,000; 5 new and 5 expired per update): 0% without renewals, 100% as soon as one listed entry's expiry is extended. Prefix churn in published feeds (/24s replaced by other /24s, TestElementSyncTiming's neighbour replacement) stays a delta. Rebuild timings (7.3/amd64, 50k v4 + 10k v6, TestElementSyncTiming): one /32 cut out of a /16 128 ms, the /16 restored 126 ms (100k intervals written: the set under its staging name, then its final name), versus 16–25 ms for small deltas; with the 4.18 policy forced, 132–163 ms. TestDatapathNeverOpensDuringUpdates "small deltas" (6 states, 4 of the 6 transitions reshape C's interval): ~50 deltas (~10 ms) and ~100 rebuilds (~130 ms) per 15 s, C delivered 0; with 4.18 forced, all rebuilds, C delivered 0. TestDiagLeak on 7.3: every shape 0, K (deltas + overlap rebuilds) median 129 ms.
- Intermediate states (EL8 TestReplaceIsAtomicForReaders, "59 inconsistent" of 561 reads): a staged rebuild is four commits. In between, the table holds the staged ruleset (rules look up `<name>__stage`, marked with the staged ruleset's fingerprint) or the final-named copy unreferenced next to it. Every one of these states enforces exactly the old or the new policy for every address, but none equals either ruleset, so a reader other than the writing Applier (another process, `nft list`, a second Applier) can observe them; `Apply`'s "atomic" now means "the datapath never sees a state without the old or the new policy", not "readers see one of two rulesets". nfsync's own reads cannot misjudge them: the agent's drift check (CheckDrift) and post-apply self-check (selfCheck, inside Reconcile) hold the agent's mutex, under which every Apply runs, and the Applier's `Current` and `Generation` now also wait for an Apply of the same Applier in flight (TestReadsWaitForApply). A table left in an intermediate state by a crash between the rebuild's transactions reads back as drift (unrecognized names or marker), which a full replace repairs.
- Kernel release in unit tests: the fake-kernel tests no longer read the host's release (they run as root on EL8 with -tags integration and picked up 4.18's rebuild policy); the package's TestMain pins a modern release unless a test sets `Options.KernelRelease`.
- Tests: the fake kernel records any transaction that deletes and adds overlapping intervals in a set a committed rule looks up, and TestMain fails the package on it. Unit tests: shapes around C (deltas and rebuilds both exercised), random lists (both), expiry changes rebuild, overlapping delta rebuilt in the element path; full replace kept-set deltas use disjoint changes. Integration: "small deltas" now alternates neighbour-only updates (deltas) with reshapes of C's interval (rebuilds) and requires both and C = 0; TestElementDeltaKernelShapes accepts either per state and requires both; TestDiagLeak keeps J as the raw kernel diagnostic (overlapping same-key delta), K/L/M report nfsync's behaviour; TestReplaceIsAtomicForReaders runs with the host's policy and with staged rebuilds forced, accepting intermediate states only if they enforce the old or new policy.

**D23. Trust-boundary hardening (security audit part A, 2026-12-08).** See `docs/security-model.md` for the threat model.
- Weak signing keys: a trusted public key that is a small-order point (32 zero bytes, the identity, and the other six) is refused by agent config validation, `sign.NewVerifier` and `sign.DecodePublicKey`. With such a key the signature (R = identity, S = 0) verifies for about one message in eight, so anyone could sign manifests; an all-zero placeholder key left in a config would have been exactly that.
- State directory: `state.Open` refuses a `state_dir` (or its `lists/`) that someone other than root or the agent's user could change: every component, and every symlink on the way (as given and resolved), must be owned by root or the effective user; the directory must not be group- or world-writable, a parent only with the sticky bit. Whoever can write it can delete `state.json` and so reset anti-rollback (an older signed, unexpired manifest would be accepted again). The systemd unit (`StateDirectoryMode=0700`) and the Kubernetes hostPath already comply.
- HTTP source and HTTP publish: redirects are followed (at most 10, to any host) but never from `https` to `http`, which would send the request and, for the same host, the basic-auth credentials in clear text.
- Consul: the client never follows redirects (net/http forwards the custom `X-Consul-Token` header to any host a redirect names); a 3xx is an error. Consul response bodies echoed in errors are truncated to 200 bytes with control characters replaced.
- File source: only regular files are read (opened non-blocking, so a FIFO cannot hang the agent; devices and `/proc` files are refused), with the size limit enforced while reading, not only by a prior `stat`.
- List files: gzip input is capped at 256 MiB decompressed (`lists.MaxDecompressedSize`), the same as the fetch limit for plain files. The agent only parses hash-pinned lists, but `build --previous` and `diff` parse unverified remote releases.
- `nfsync diff` / `build --previous` (`build.LoadRelease`, no signature check): a list `source` override may name a local path only when the release location is itself local, as on the agent (D12), so a remote manifest cannot make CI read local files.
- Formerly open, resolved (follow-up, 2026-12-08): (a) freeze: re-confirming a known manifest (unchanged, `304`, same bytes, a Consul watch's "no change", or a rejected one) counts as source contact only while that manifest is unexpired; after its `expires` the pass sets `last_error` "source serves an expired manifest (version N expired at ...)", `source_last_success` stays put and `max_staleness`/`on_failure` apply. With no contact since start (LKG restored), staleness counts from the enforced manifest's `expires` once passed, so a restart does not reset it. (b) The manifest is fetched with `config.MaxManifestSize` (16 MiB; `nfsync build` refuses larger) and the signature with `sign.MaxSignatureFileSize` (4 KiB) via the optional `source.LimitedFetcher` (all four sources; `build.LoadRelease` too); lists keep 256 MiB. (c) Anti-rollback: the last applied version is accepted again only with the same manifest sha256 (already in `state.json` as `manifest_sha256`; a record without one accepts); otherwise "version N already applied with different content; publish with a higher version" (`state.ErrVersionReused`), overridable by `force_version`. LKG restore and drift re-apply do no version check; restart re-fetches the identical bytes.

**D24. Apply-side and local-surface hardening (security audit part B, 2026-12-08).**
- Proxy `config_dir`: before writing or validating anything, the HAProxy applier creates `config_dir` (0755) if needed and refuses it unless it, every parent, and every symlink on the way (as given and resolved) are owned by root (or the agent's user) and not writable by group or others; a parent may be world-writable only with the sticky bit. nfsync runs `haproxy -c` on, and HAProxy loads, these files as root, so a writable directory would let a local user make root run their config (`lua-load`, `external-check command`). Same rule as D23's `state_dir`. Files stay 0644/0755 so HAProxy can read them after dropping privileges (the ACL files are therefore readable by local users; documented in proxy-mode.md).
- Rendering never trusts validation alone: the HAProxy renderer re-checks every listener, backend, server and list name against `NamePattern` and `balance` against its enum (addresses were already re-parsed), and the staged file paths must be local to the staging directory. The nftables structure check rejects rule comments and interface names containing `"`, `\` or control characters, because `render.Text` (the `nft -c -f -` input) quotes without escapes.
- Commands the agent runs (`haproxy -c`, `proxy.reload_command`, `rollback.command`) get the agent's environment minus source credentials (`CONSUL_HTTP_TOKEN`, `CONSUL_HTTP_AUTH`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_SECURITY_TOKEN`, `AWS_CONTAINER_AUTHORIZATION_TOKEN`), plus their documented `NFSYNC_*` variable.
- Revocation parses safe-list sources exactly like the renderer (surrounding space, host bits), so a source the kernel enforces is never missed and its flows never look newly blocked.
- Status listener: `ReadHeaderTimeout` 5s, `ReadTimeout` 10s, `WriteTimeout` 30s, `IdleTimeout` 60s, `MaxHeaderBytes` 16 KiB; only GET/HEAD on `/healthz`, `/status`, `/metrics`; `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`; a warning is logged when `listen` is not loopback (the endpoints are unauthenticated). Free-text `/status` fields (`last_error`, `warnings`, `last_rollback.reason`, revocation errors and details, `proxy.last_error`) have embedded URLs redacted (userinfo, query and fragment become `REDACTED`) and are capped at 4 KiB; the "reconcile failed" log line is redacted the same way. Metrics label values were already escaped.
- `healthcheck`, `status` and the rollback `/healthz` self-request use no environment proxy, never follow redirects (a 3xx is a failure) and time out after 10s by default; `status` defaults to `$NFSYNC_LISTEN` and caps the body at 16 MiB.
- `delete-table` accepts only `NamePattern` names and deletes a table only if it has the `nfsync_meta` marker chain (every ruleset nfsync writes has it), unless `--force` is given.
- systemd: `nfsync.service` adds `PrivateDevices`, `ProtectKernelTunables`, `ProtectKernelLogs`, `ProtectClock`, `ProtectHostname`, `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `SystemCallFilter=@system-service` (`EPERM`), and `ConfigurationDirectoryMode=0700`. `haproxy -c` and a custom `reload_command` inherit this sandbox (the default `systemctl` asks PID 1). `nfsync-baseline.service` gets only the kernel and syscall subset (no file-system restrictions: in proxy mode early boot must not depend on more units). Verified end to end in a systemd container (Debian 13, proxy mode, revocation); not yet on the D1 distro matrix.
- Release and AMI: `scripts/release.sh` passes API tokens to curl from 0600 header files (`-H @file`), never in argv, with `umask 077` and a checked `GNUPGHOME` temp dir; `nfsync-configure` no longer writes a fixed `/tmp` path as root. Terraform: `kms:Decrypt` for the source bucket keys is limited to `kms:ViaService` `s3.*`.
- Not changed (accepted): `/status` and `/metrics` on `127.0.0.1` are readable by every host process and `hostNetwork` pod, and a local process that binds the port first makes the agent's listener fail; `proxy.config_dir` is reported in `/status`; `allowed_client_cidrs` and `proxy_egress_cidrs` default to `0.0.0.0/0` in the Terraform module (service ports and egress, not management ports); manifests rejected by the rollback self-check are remembered in memory without a bound (each needs a newly signed, higher version).

**D25. Pre-pilot review fixes ([issue #1](https://github.com/shadowdao/nfsync/issues/1), 2026-12-09).** Amends sections 6, 7, 9 and 13.
- Boot: `nfsync-baseline.service` gets `ConditionPathExists=/etc/nfsync/agent.json`, and `nfsync.service` `Wants=` instead of `Requires=` it. Before, a config written by user data after the baseline unit ran made the baseline unit fail, and `nfsync.service` was then skipped on the failed dependency and never retried, leaving the host unfiltered. `run` applies last-known-good or the baseline itself before anything else, so the hard dependency added no protection; `Restart=always` now picks up a late config.
- `on_failure: "closed_new"`: the policy chain becomes `ct state established,related accept; drop`. Established flows on the policy's ports survive a staleness failure; revocation treats them as accepted (nothing to kill). Needs no local permission: it is between `closed` and `open`, and the key can already accept anything on a policy port.
- `rollback.on_list_changes` (local, default false): list-only (element) changes get the rollback self-check too. Off by default because every list update then blocks the reconcile loop for the window.
- `run` startup with an unusable last-known-good (not "not found"): if the kernel holds the configured table, it is not exactly the baseline, and its safe-list rules and their sources equal those rendered from the current local config, it is kept (adopted as the applied ruleset for drift repair; `configured` stays false, `last_error` says why) instead of being replaced by the baseline. Otherwise the baseline is applied as before. At boot the table is empty or the baseline, so nothing changes there.
- `nfsync seed-state`: fetch, fully verify (including expiry and anti-rollback) and save the current manifest and lists as last-known-good without touching nftables or HAProxy; for baking into images, so new instances have a policy and an anti-rollback floor when the source is down.
- Consul: a KV read (fetch or watch) that fails with a 5xx is retried once with `?stale`, so a cluster without a leader can still serve the (signed) manifest. Default consistency is kept whenever the leader answers, so a lagging follower is never read in normal operation.
- Torn reads: manifest and signature are separate reads; if they don't verify together, both are read once more before the signature error is reported.
- Documented, not changed: a never-configured host stays at the baseline (503) until a valid manifest arrives; the signing key is a fleet-wide firewall key outside the safe list (no local per-port ceiling yet); drift repair is periodic (`nft flush ruleset` leaves a window); `ct state` rules load conntrack; the Consul token file must be readable without `CAP_DAC_OVERRIDE`. See `docs/operations.md`.

**D26. Structured events and drop logging (2026-12-09).**
- Logs stay on stderr; nfsync does not ship logs (no cloud credentials or vendor SDKs in a root firewall agent; a slow log endpoint must never stall enforcement). `log.format: "json"` uses `slog.JSONHandler`. Significant lines carry `event=<name>` from `internal/events`; names are a stable interface (catalogue in `docs/agent-config.md#logs`). `policy_state` is logged on transitions only (replaces the per-pass "POLICY FAILED OPEN" warning).
- Drop logging (`log.drops`, local, opt-in): the renderer puts a twin before every drop rule (policy deny, allow_listed default, failed closed and closed_new drops; the final default drop only with `default_inbound`): same match, no verdict, `limit rate R/second burst B packets log prefix "nfsync <drop rule comment>" group G snaplen 128`. A twin rather than `log` in the drop rule itself because `limit` is a match: packets over the limit would skip the drop. The kernel limit is per rule; the agent adds a global cap (`max_events_per_second`) and reports the excess. `ir.Rule.Log` carries the statement; compile, decode (readback must round-trip for drift detection), text and validation support it.
- The agent reads the group with its own nfnetlink_log client (`internal/droplog`, mdlayher/netlink; no cgo, no libnetfilter_log), copy mode packet, 128 bytes, 100 ms flush timeout. Binding needs CAP_NET_ADMIN and fails with EBUSY if another process holds the group; drop logging then reports the error in `/status` and the agent keeps enforcing. Only packets whose prefix starts with the marker are turned into events. The parser is fuzzed.
- Proxy mode refusals (HAProxy) are not covered; the built-in proxy (`docs/design/builtin-proxy.md`) emits `proxy_conn` events.

**D27. Built-in proxy replaces HAProxy (2026-12-09; supersedes the HAProxy parts of D18).** Design and rationale: `docs/design/builtin-proxy.md`.
- Two processes, one binary. The agent (`nfsync run`, root, CAP_NET_ADMIN) keeps fetching, verifying and applying nftables; for the proxy stanza it writes a deterministic `config.json` (listeners, backends, timeouts, the listener lists compiled to prefixes with expiries, and the local proxy settings) and `freshness.json` to `proxy.handoff_dir` (`/run/nfsync/proxy`, `root:nfsync-proxy` 2750, files 0640, written atomically). `nfsync proxy` (`nfsync-proxy.service`, user `nfsync-proxy`, only CAP_NET_BIND_SERVICE) watches the directory (inotify plus a poll), applies the config in place and writes `status.json` to `/run/nfsync-proxy` (applied or rejected, config hash, pid, a 2s heartbeat). The agent waits up to `proxy.check_timeout` for an acknowledgement naming its hash; a rejection or timeout fails the apply and the D18 rollback rules apply unchanged. The proxy trusts only root-owned files in a root-owned directory that is not group/other writable.
- Handoff in `/run` on purpose: after a reboot the proxy serves nothing (503 on `/healthz`) until the agent of this boot has verified a manifest; while the agent is stopped or restarting the proxy keeps serving the last handoff and its connections. No `Requires`/`PartOf` between the units.
- Listener lists are evaluated per connection on the PROXY header source (`accept_proxy`) or the peer address: deny first, then any allow list. Staleness and `on_failure` work as on filter policies, using `freshness.json` (staleness keeps counting while the agent is down). A config change closes established connections whose verdict changes from allowed to denied (`revocation` per listener, `max_kills`, `drop_established`, local method `proxy`), never on the first config or a rollback restore (`no_revoke`).
- Data path: `io.Copy` (splice on Linux) in bounded rounds with deadlines, half-close, resets propagated with `SO_LINGER 0`. Limits taken before `Accept` (per listener and global, default from `RLIMIT_NOFILE`). Backends: DNS re-resolved every `resolve_interval`, TCP health checks, roundrobin/leastconn/source, optional PROXY v2 to servers.
- Upgrades: `systemctl reload` runs `nfsync proxy reload --pid $MAINPID`, which sends SIGUSR2; the old process starts the binary on disk with the listening sockets as inherited descriptors (no `SO_REUSEPORT`), the new process sends `MAINPID`/`READY=1` (`NotifyAccess=all`) once it has applied the handoff, and the old one stops accepting and drains for `--upgrade-drain-timeout` (1h). `systemctl restart` reports 503 for `--stop-grace`, then drains for `--drain-timeout`.
- Observability: the proxy's own endpoint (`--listen`, default `127.0.0.1:9181`, optional PROXY header so an NLB HTTP check works in PROXY v2 mode) with `/healthz`, `/status`, `/metrics`; events `proxy_conn` (log_connections all by default), `proxy_revoke`, `proxy_limit`, `proxy_stale`, `proxy_server_state`, `proxy_config`, `proxy_drain`, `proxy_upgrade`, `proxy_suppressed`, rate-limited.
- Removed: the HAProxy applier and settings (`proxy.haproxy_bin`, `config_dir`, `reload_command` are rejected), no migration period (no live deployments). Tests: unit and race tests for every package, `make proxy-integration` (two processes, real nftables, revocation, upgrade under load) and `make systemd-integration` (the units under systemd).

**D28. Proxy balancing features and UDP listeners (2026-12-10; amends D27 and the UDP parts of section 14 and D18).** Design: `docs/design/builtin-proxy.md` sections 2.12 and 4.7.
- Servers: `weight` (0-256, default 1; smooth weighted roundrobin, weighted leastconn, weighted rendezvous for source), `backup`, `max_connections` with a FIFO backend queue (`timeouts.queue`, 5s; a freed slot goes to the head of the queue). Backends: `slow_start`. Health checks: `type` `tcp` (send/expect), `http` (path, host, expected status), `udp`; `port`; `tls` (unverified).
- Listeners: `routes` choose the backend by TLS SNI read without terminating TLS (`timeouts.client_hello`, 5s; no match, no SNI, not TLS or silence go to `backend`, which becomes optional; none: `verdict: no_route`). `per_client` limits concurrent and new connections per client address (IPv6 /64), fail-open beyond 2^20 tracked clients per listener (`verdict: limited`).
- `mode: "udp"` listeners are accepted (reverses "no userspace UDP proxy"): flows per client address and port with an idle timeout (`timeouts.udp`, 30s), the same lists, limits, balancing and revocation as TCP, optional PROXY v2 per datagram; no `accept_proxy` or `routes`; a backend serves one protocol and UDP backends need an explicit `health_check`. Servers see the proxy's address.
- Operators drain a server at run time with `nfsync proxy server drain|ready BACKEND SERVER` (control socket in the proxy's status directory; root or the proxy user); kept across reloads, not restarts.
- Compatibility: new handoff fields are omitted when unused, so configs that use none of them stay readable by older proxies; the manifest fields are new in 0.3.0 like the rest of the stanza's additions.
