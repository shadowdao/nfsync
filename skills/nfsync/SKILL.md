---
name: nfsync
description: Plans, builds, signs, publishes and operates nfsync, a Linux agent that keeps nftables IP allow and deny lists in sync across hosts from a signed source (manifest plus IP lists, ed25519), including proxy mode, its built-in TCP/UDP proxy for services that cannot run the agent, often behind an AWS NLB. Use when the user mentions nfsync, wants to filter inbound traffic by IP lists on many Linux hosts or Kubernetes nodes, writes an nfsync project, list files or agent.json, runs nfsync build, validate, render, diff, keygen, sign or publish, publishes releases to S3, HTTP, a directory or Consul, rotates signing keys, sets up proxy mode or an NLB proxy tier and sizes it, or troubleshoots agents (signature, environment, expiry, staleness, rollbacks, proxy errors).
---

# nfsync

nfsync keeps nftables IP filtering in sync across Linux hosts. Operators keep a **project** (policies,
list files, optional proxy stanza) in git, `nfsync build` it into a **release** (`config.json`,
`config.json.sig`, `lists/<name>.<sha256>.txt`), sign it, and `nfsync publish` it to a **source**
(`file`, `http`, `s3`, `consul`). Agents (`nfsync run`) verify the signature, environment, expiry and
version, then apply one atomic nftables transaction to `table inet nfsync`. **Proxy mode** adds the
built-in proxy (`nfsync proxy`) on proxy hosts in front of services that can't run the agent.

## Version and sources of truth

This skill targets **nfsync 0.3.0**. Check with `nfsync version` (a source build prints `dev`).
Before 1.0 a minor release may change the manifest, agent settings or CLI. When this skill and the
installed tool disagree, the tool wins: check `nfsync help`, `nfsync <command> --help`,
`nfsync schema` (manifest JSON Schema), `nfsync schema --agent` (agent config schema), and the
repository docs (`README.md`, `docs/*.md`, `CHANGELOG.md`) if available. Never invent commands,
flags or fields; verify them against `--help` or the schema first.

## Safety rules (always)

1. **Confirm before changing a live host or a production source.** Ask explicitly before: starting,
   restarting or stopping `nfsync*` units, `nfsync run` (also `--once`), `nfsync apply-baseline`,
   `nfsync delete-table`, `nft` writes, editing `/etc/nfsync/agent.json` on a host, proxy
   reload/restart/drain, and any `nfsync publish` without `--dry-run` to a non-local destination.
   Production publishes need a "yes" after the user has seen the diff.
2. **Validate, dry-run and diff before every publish:** `nfsync build` (no warnings left
   unexplained) → `nfsync validate --strict --environment <env>` → `nfsync diff <published> release/`
   → `nfsync publish ... --dry-run` → publish. Always pass `--agent-config` (or `--public-key`) to
   `publish` so a release signed with an untrusted key is refused.
3. **Never lock out management.** Every agent config keeps a safe list covering management access
   (SSH/bastion/VPN), load-balancer health checks, cluster peers and scrapers. Check it with
   `nfsync render --baseline --config agent.json` before the first apply on any host; a new host
   sits in the baseline (drop all inbound except the safe list) until it gets a valid manifest.
4. **Staging first.** Staging environment, then a prod canary, then the fleet. Agent config and
   binary changes skip the rollback self-check, so they always go canary first.
5. **Never handle private key material.** Don't read, print, copy, paste, upload or commit signing
   keys (`*.pem` from `nfsync keygen`), and don't ask for them. The user runs signing commands
   themselves or CI signs with a secret. Claude may pass a key *path* to a command only when the
   user asks. Ensure `*.pem` is git-ignored. Public keys are fine to handle.
6. Never touch nftables tables other than nfsync's (`table_name`, default `nfsync`), and don't
   suggest `nft flush ruleset`.

## Workflow

| Phase | Do | Reference |
|---|---|---|
| 1. Plan | Short interview (below), then written recommendations with reasons and concrete settings | [planning-and-recommendations.md](references/planning-and-recommendations.md) |
| 2. Build | Scaffold project from templates, write lists, `build`, `validate`, `render`, `diff` | [project-and-lists.md](references/project-and-lists.md) |
| 3. Sign | `keygen` (user), `build --sign-key` (user or CI), rotation plan | [signing-and-publishing.md](references/signing-and-publishing.md) |
| 4. Publish and deploy | `publish --dry-run`, then publish (confirmed); CI pipeline; install agents; canary rollout; verify | [signing-and-publishing.md](references/signing-and-publishing.md), [deploy.md](references/deploy.md) |
| 5. Configure and operate | agent.json tuning, proxy stanza, monitoring, troubleshooting | [agent-config.md](references/agent-config.md), [proxy-mode.md](references/proxy-mode.md), [troubleshooting.md](references/troubleshooting.md) |

Users often enter mid-way ("my agent says signature mismatch", "add an IP to the blocklist"); start
at the matching phase and only interview for what that task needs.

## Phase 1: the interview

Ask in one compact message, grouped, with a proposed default for each so the user can answer
"defaults are fine". Ask only what changes the recommendation; skip what the user already said.
Follow up only on answers that open a branch (proxy mode, Consul, Kubernetes).

1. **Where does it run?** Hosts that can run the agent / services that can't (→ proxy mode) /
   Kubernetes nodes / AWS behind an NLB. Distro and kernel (EL8 = 4.18?). Other firewalls
   (`nftables.service`, firewalld, Docker)? *Default: filter mode on the hosts.*
2. **Ports and policies.** Which ports to protect, and per port: allow only listed sources
   (`allow_listed`) or block listed sources (`deny_listed`)?
3. **Lists.** Sources (office/VPN ranges, partners, threat feeds), size, how often they change,
   temporary entries that should expire? *Default: lists in git, feeds committed by a scheduled job.*
4. **Publishing.** Where can CI write and agents read: S3 (or R2/MinIO), HTTPS server, a directory
   delivered by config management, Consul KV? How fast must changes land? *Default: S3 + pull 60s on
   AWS, HTTPS elsewhere.*
5. **Signing.** Who signs: CI with a secret, or a person offline? Environments (names), one key each?
   *Default: CI secret per environment, key ids like `prod-2026`.*
6. **Failure posture.** If the source is unreachable for long, keep enforcing, refuse new
   connections, or close everything? Long-lived connections on these ports? May any port fail open?
   *Default: no `max_staleness` (keep enforcing); `closed_new` where staleness must matter.*
7. **Safe list.** Where do management, health checks, monitoring and cluster peers come from?
   (No default: this must be answered.)
8. **Proxy mode only.** Protocol (TCP/UDP), TLS with several hostnames (SNI), client IP preserved
   or rewritten (→ PROXY protocol), does the backend need the client IP, peak new connections/s,
   concurrent connections, throughput, connection lifetime, AZs.
9. **Operations.** Metrics stack (Prometheus? CloudWatch? Datadog?), log pipeline, who gets alerts,
   pilot group.

Then write the recommendation (template at the end of the planning reference): each decision, its
reason, and the exact settings (project fields, agent.json, CI, sizing arithmetic for proxy hosts).
Offer to scaffold the project next.

## Decision rules (summary)

- Can run the agent → **filter mode** on the host; can't → **proxy mode** on ≥2 proxy hosts in ≥2
  AZs; Kubernetes → DaemonSet, filter mode, `default_inbound: "accept"`, safe list with node and
  pod CIDRs. HTTP L7 needs → ALB/CloudFront + WAF, not nfsync proxy mode.
- Office/partner ranges → `allow_listed`; feeds and abuse blocks → `deny_listed`; temporary entries
  → `expires=` tokens.
- Source: AWS → `s3` (instance role, CI `PutObject`); generic → `http(s)` with ETags; config
  management already ships files → `file`; Consul present and changes must land in ~1 s → `consul`
  + `trigger.type: "watch"` (lists > 512 KiB need a per-list `source`).
- One signing key per environment, in the CI secret store; rotate by listing two public keys.
- Long-lived connections → no `max_staleness` or `on_failure: "closed_new"`; `open` only with the
  agent's `allow_fail_open: true`. Publish at least daily; `expires_in` default `168h`.
- Pilot: `revocation.methods: ["rules"]`, `rollback.on_list_changes: true` + a readiness
  `rollback.command`, dedicated test key, short `expires_in`.
- Proxy client IP: preserved (NLB instance targets) → filter policies on listener ports (option A);
  rewritten → `accept_proxy` + listener `allow`/`deny`, policy admits only the LB (option B). Backend
  needs client IP → `send_proxy_v2`.
- Proxy sizing (c7g.large, measured): ~32,000 new conn/s per 2-vCPU host (~50 µs CPU each), ~11 KB
  (4 KB proxy + 7 KB kernel) and 2 fds per idle connection, bytes cross the host twice (≤ ½ baseline bandwidth), < ~10,000
  concurrent connections per backend server address, conntrack ≥ 2 × concurrent + conn/s × 120 s;
  size for 2 × peak with one AZ gone, then load test.

## Phase 2: build (quick path)

```sh
cp -r <skill>/templates/filter-project project            # or templates/proxy-project
cp <skill>/templates/agent/agent-s3.json project/agent.json   # match the source; fill in key and safe list
# edit project/nfsync.project.json and the list files
nfsync build project/ --out release/ --agent-config project/agent.json --previous <published-location>
nfsync validate --strict --environment <env> release/config.json
nfsync render --config project/agent.json release/config.json        # ruleset preview
nfsync render --baseline --config project/agent.json                 # safe-list-only baseline
nfsync diff <published-location> release/                            # or two release dirs
```

`<skill>` is this skill's directory. Until the public key is filled in, `--agent-config` fails
(`public key: invalid base64`); leave it out for a first unsigned trial build. Explain every build
warning to the user. Proxy mode: also
`nfsync render --config project/agent.json --proxy release/config.json`.

## Phase 3: sign

The user (or CI) runs:

```sh
nfsync keygen --key-id staging-2026 --out staging-2026.pem    # prints the public key entry for agent.json
nfsync build project/ --out release/ --sign-key staging-2026.pem --agent-config project/agent.json
```

Put the printed public key into `signing.public_keys` of `project/agent.json` and every agent.

## Phase 4: publish and deploy

```sh
nfsync publish release/ --dest <url> --agent-config project/agent.json --dry-run
nfsync publish release/ --dest <url> --agent-config project/agent.json     # after confirmation
```

`publish` uploads lists, then the signature, then the manifest, skips unchanged objects and never
deletes. Destinations: `file:///path`, `s3://bucket/prefix/`, `https://host/path/` (PUT/WebDAV),
`consul://host:8500/prefix/`. Then install agents (canary first) and verify with `nfsync status`,
`nfsync healthcheck` and `/metrics`; see [deploy.md](references/deploy.md).

## Phase 5: operate

- Agent settings, safe list, rollback, revocation, metrics, alerts, logs:
  [agent-config.md](references/agent-config.md).
- Proxy stanza (0.3.0: weights, backup, `max_connections` + queue, `slow_start`, health check
  types, SNI `routes`, `per_client`, UDP listeners, `nfsync proxy server drain|ready`), NLB
  specifics: [proxy-mode.md](references/proxy-mode.md).
- Error messages and fixes: [troubleshooting.md](references/troubleshooting.md).
- Everyday change ("block this IP for a week"): add `203.0.113.9  # ticket 123 expires=<UTC time>`
  to the deny list, open a PR (CI posts the diff), merge (CI signs and publishes). Without CI: build,
  validate, diff, dry-run, confirm, publish.
- Roll back by republishing old content with a **higher** version; agents refuse lower versions.

## Templates

All templates validate with `nfsync build`/`validate`; documentation IP ranges and
`<printed by nfsync keygen>` must be replaced. Environments are `staging` / `staging-proxy`.

| Path | What |
|---|---|
| `templates/filter-project/` | Project: `public-web` (deny-listed 80/443) and `admin` (allow-listed 8443), lists incl. an expiring entry, a feed file |
| `templates/proxy-project/` | Proxy-mode project: PostgreSQL listener to a DNS-named backend, allow-listed clients (option A) |
| `templates/agent/agent-file.json`, `agent-http.json`, `agent-s3.json`, `agent-consul.json` | Filter-mode agent.json per source type |
| `templates/agent/agent-proxy.json` | Proxy-mode agent.json (S3 source, NLB health-check safe list) |
