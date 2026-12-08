# nfsync

Keeps nftables IP allow/deny filtering in sync across Linux hosts from a central,
version-controlled, signed configuration source, without redeploying infrastructure.

**Status:** early development (milestone M1). See [`nfsync-spec.md`](nfsync-spec.md) for the
design; section 18 records the decisions made so far.

- Single static Go binary (`linux/amd64`, `linux/arm64`), no runtime dependencies: rules are
  applied over netlink.
- Owns only `table inet nfsync`; coexists with Docker, Kubernetes, fail2ban and others.
- Fails closed by default, with a local, never-remote safe list for management access.

## Building

```sh
make build        # bin/nfsync
make build-all    # dist/nfsync-linux-{amd64,arm64}
make test         # unit tests
make integration  # nftables tests in a disposable container (needs Docker)
```

## Licence

Apache-2.0. See [LICENSE](LICENSE).
