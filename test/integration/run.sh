#!/usr/bin/env bash
# Runs the privileged integration tests inside a disposable Docker container
# (`make integration`). Nothing is built on the host.
#
# The container gets CAP_NET_ADMIN (nftables) and CAP_SYS_ADMIN (unshare(2)
# for the tests' extra network namespaces), AppArmor unconfined (the default
# docker profile blocks mounts/unshare details; the option is a no-op on hosts
# without AppArmor). nftables state lives in the container's own network
# namespace and in namespaces the tests create, so the host is not touched.
#
# The repository is copied in with `docker cp` rather than bind-mounted, so
# this also works when the Docker daemon is not on the same filesystem (CI
# job containers talking to the host daemon through its socket, remote
# daemons).
#
# Works on amd64 and arm64 hosts (golang images are multi-arch).
#
# Environment:
#   NFSYNC_IT_IMAGE           image to use (default golang:1.27)
#   NFSYNC_IT_MODCACHE_VOLUME optional docker volume name mounted as the Go
#                             module cache (speeds up repeated runs; without it
#                             modules are downloaded on every run)
#   NFSYNC_IT_RUN             optional `go test -run` regexp
#
# Exit status is the tests' exit status.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
image=${NFSYNC_IT_IMAGE:-golang:1.27}
name=nfsync-it-$$

cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT

args=(
	--name "$name" --rm
	--cap-add NET_ADMIN --cap-add SYS_ADMIN
	--security-opt apparmor=unconfined
	-e CGO_ENABLED=0
	-e "NFSYNC_IT_RUN=${NFSYNC_IT_RUN:-}"
	-w /src
)
if [[ -n "${NFSYNC_IT_MODCACHE_VOLUME:-}" ]]; then
	args+=(-v "${NFSYNC_IT_MODCACHE_VOLUME}:/go/pkg/mod")
fi

# shellcheck disable=SC2016 # expanded inside the container
script='
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends nftables iproute2 netcat-openbsd util-linux curl >/dev/null
echo "kernel $(uname -r) $(uname -m); $(nft --version); $(go version)"
run=()
if [ -n "$NFSYNC_IT_RUN" ]; then run=(-run "$NFSYNC_IT_RUN"); fi
if [ "$NFSYNC_IT_RUN" = e2e ]; then ./test/integration/e2e.sh; exit; fi
go test -tags integration -count=1 -timeout 30m -v "${run[@]}" ./test/integration/... ./internal/apply/...
if [ -z "$NFSYNC_IT_RUN" ] || [ "$NFSYNC_IT_RUN" = e2e ]; then ./test/integration/e2e.sh; fi
'

docker create "${args[@]}" "$image" bash -c "$script" >/dev/null
docker cp "$repo/." "$name:/src"
docker start -a "$name"
