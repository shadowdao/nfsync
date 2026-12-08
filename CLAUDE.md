# nfsync: notes for coding agents

- Spec: `nfsync-spec.md`. Section 18 (decisions log) overrides earlier sections.
- Module: `github.com/shadowdao/nfsync`. Go 1.27. `CGO_ENABLED=0` always; the binary must stay static.
- Shared contracts (change only deliberately, and update all users):
  - `internal/config/types.go`: agent config + manifest structs (source of truth for the JSON Schema).
  - `internal/ir/ir.go`: backend-neutral ruleset IR and the chain layout.
  - `internal/render/render.go`: renderer input.
  - `internal/lists/types.go`, `internal/apply/apply.go`, `internal/source/source.go`: interfaces.
- Standard library first. Use `net/netip` for all IP/prefix handling.
- Errors returned to users name the location: JSON path for config errors, `file:line` for list errors.
- Tests: `make test` (unit, no privileges). `make integration` runs `test/integration` inside a
  disposable Docker container with `CAP_NET_ADMIN`/`CAP_SYS_ADMIN`; tests needing privileges call
  `testutil.RequireNetAdmin(t)` and skip otherwise.
- Golden files live in `testdata/` next to the test; regenerate with `go test ./... -update`.
- Never touch any nftables table other than the configured one (default `nfsync`).
