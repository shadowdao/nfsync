# Security policy

nfsync runs as root on every host it protects and decides which traffic reaches them, so we treat
security reports as the highest priority.

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion for a security problem.**

Report it privately through GitHub's
[private vulnerability reporting](https://github.com/shadowdao/nfsync/security/advisories/new)
("Report a vulnerability" on the repository's Security tab). Include:

- the nfsync version (`nfsync --version`), kernel version (`uname -r`) and distribution;
- the mode (filter or proxy) and source type (file, HTTPS, S3, Consul);
- what an attacker needs (network position, signing key, local user, a pod on the node, ...) and what
  they gain;
- steps or a proof of concept. Redact real addresses, keys and tokens.

We aim to acknowledge a report within a few working days, agree on a fix and a disclosure date with
you, and credit you in the advisory and the changelog unless you prefer otherwise. Fixes are released
as a new patch version with a GitHub security advisory (and a CVE where appropriate).

## Supported versions

nfsync is pre-1.0. Security fixes go into the latest minor release only (currently 0.2.x); upgrade to
the newest patch release to receive them.

## Scope

In scope: the `nfsync` binary, the agent and the built-in proxy (`nfsync proxy`, including its PROXY
protocol parser and its HTTP endpoint), the published release artifacts and container image, and
the deployment files in this repository (`packaging/`, `deploy/`). The threat model, what the
signature covers and the trust assumptions are described in
[docs/security-model.md](docs/security-model.md).

Out of scope: vulnerabilities in the Linux kernel, nftables, the Go standard library or cloud services themselves
(report those upstream; tell us if nfsync should work around one), and problems that require an
attacker who already holds a trusted signing key or root on the host.

## Proxy mode privilege separation

In proxy mode, the code that handles client connections does not run as root. Two processes from the
same binary share the work ([docs/proxy-mode.md](docs/proxy-mode.md)):

- **The agent** (`nfsync run`, `nfsync.service`) runs as root with only `CAP_NET_ADMIN`. It is the
  only component that fetches and verifies manifests and changes nftables. It never accepts client
  traffic and never connects to a backend.
- **The proxy** (`nfsync proxy`, `nfsync-proxy.service`) runs as the unprivileged system user
  `nfsync-proxy` with only `CAP_NET_BIND_SERVICE` (to bind listener ports below 1024; a drop-in can
  remove it). The unit is sandboxed: `NoNewPrivileges`, a read-only file system except its runtime
  directory (`ProtectSystem=strict`), private `/tmp` and devices, no access to home directories, the
  kernel's tunables, modules, logs or the clock, `AF_UNIX`/`AF_INET`/`AF_INET6` sockets only,
  `MemoryDenyWriteExecute`, and a `@system-service` system call filter without `@privileged`. It
  cannot read the agent's config (which may hold source credentials) or `state_dir`, and cannot
  change nftables.
- **The handoff.** The agent passes the proxy its config in `/run/nfsync/proxy` (`root:nfsync-proxy`,
  mode `2750`, files `0640`). The proxy only reads a `config.json` that is a regular file owned by
  root and not writable by group or others, in a directory whose every component (and every symlink
  on the way) is owned by root and not writable by group or others (a world-writable parent only with
  the sticky bit). It refuses anything else, keeps serving its previous config and reports the error.
  The file is decoded strictly (unknown fields are errors, size-limited) and validated again. The
  proxy reports back in `/run/nfsync-proxy/status.json`; the agent treats that file as untrusted
  input (size limit, strict decoding, control characters replaced and free text capped). A compromised
  proxy can forward, drop or log the traffic it proxies and misreport its status (making the agent
  report `applied` or roll back), but cannot change what nftables enforces.
- The handoff is on tmpfs, so after a reboot the proxy serves nothing until the agent of this boot
  has verified a manifest and enforced nftables.

The proxy's HTTP endpoint (`/healthz`, `/status`, `/metrics`, default `127.0.0.1:9181`) has no
authentication, like the agent's; expose it only to the load balancer's health checks and your
monitoring.

## Verifying releases

Every release's `SHA256SUMS` is signed with the release key
`997F 4330 460F BB04 B967  FF0E 5F40 5008 8E14 57E9`
([docs/release-signing-key.asc](docs/release-signing-key.asc)); see the README's install section.
Container images hold the exact binary listed in that file
([docs/kubernetes.md](docs/kubernetes.md#verifying-the-image)).
