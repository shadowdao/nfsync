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

nfsync is pre-1.0. Security fixes go into the latest minor release only (currently 0.1.x); upgrade to
the newest patch release to receive them.

## Scope

In scope: the `nfsync` binary and agent, the published release artifacts and container image, and
the deployment files in this repository (`packaging/`, `deploy/`). The threat model, what the
signature covers and the trust assumptions are described in
[docs/security-model.md](docs/security-model.md).

Out of scope: vulnerabilities in the Linux kernel, nftables, HAProxy or cloud services themselves
(report those upstream; tell us if nfsync should work around one), and problems that require an
attacker who already holds a trusted signing key or root on the host.

## Verifying releases

Every release's `SHA256SUMS` is signed with the release key
`997F 4330 460F BB04 B967  FF0E 5F40 5008 8E14 57E9`
([docs/release-signing-key.asc](docs/release-signing-key.asc)); see the README's install section.
Container images hold the exact binary listed in that file
([docs/kubernetes.md](docs/kubernetes.md#verifying-the-image)).
