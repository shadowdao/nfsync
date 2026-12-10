# Contributing to nfsync

Thanks for your interest. Bug reports, documentation fixes and pull requests are welcome.

## Before you start

- **Security problems:** don't open an issue; see [SECURITY.md](SECURITY.md).
- **Bugs:** open an issue with the nfsync version, kernel (`uname -r`), distribution, mode, source
  type, what you expected and what happened. `/status` output and agent logs help (redact addresses
  and tokens).
- **Features and design changes:** open an issue first. nfsync has a written design
  ([nfsync-spec.md](nfsync-spec.md)); section 18 is the decision log and overrides earlier sections. A
  change to behaviour, the manifest format or the agent config should come with a new decision entry.

## How changes are merged

The canonical repository is a private Gitea instance; `github.com/shadowdao/nfsync` is a one-way
mirror of it. Open pull requests on GitHub as usual. A maintainer reviews them there and merges them
through the canonical repository, so your commits keep your authorship but the pull request is
closed (not "merged") on GitHub once the change appears on `main`. Don't worry about this; just keep
your branch rebased on `main` while it is under review.

## Development

Requirements: Go (the version in `go.mod`), Docker for the integration tests, Linux.

```sh
make test               # unit tests, no privileges
make integration        # real nftables in a disposable Docker container (CAP_NET_ADMIN)
make proxy-integration  # proxy mode: agent + built-in proxy + nftables in Docker
make systemd-integration # the units from packaging/ under a real systemd (privileged container)
make s3-integration     # S3 source against MinIO
make consul-integration # Consul source and publish
```

Conventions (see also [CLAUDE.md](CLAUDE.md), the notes for coding agents, which apply to humans too):

- `CGO_ENABLED=0` always; the binary must stay static. Standard library first; `net/netip` for
  everything IP.
- Errors returned to users name the location: a JSON path for config errors, `file:line` for list
  errors.
- `gofmt`, `go vet ./...` and `go vet -tags integration ./...` must be clean.
- Changes to how rules or sets are written to the kernel need integration coverage, and anything that
  could open the datapath during an update must keep `TestDatapathNeverOpensDuringUpdates` passing
  with zero packets from the always-denied address. Kernel behaviour differs between 4.18 and 7.x
  (see decisions D16–D22); say which kernels you tested on.
- Golden files live in `testdata/`; regenerate with `go test ./... -update` and review the diff.
- Never touch any nftables table other than the configured one.

## Commit messages and sign-off

Write a short summary line and explain *why* in the body. By contributing you agree that your
contribution is licensed under the project's [Apache-2.0 licence](LICENSE).

## Conduct

Be respectful and constructive; see [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
