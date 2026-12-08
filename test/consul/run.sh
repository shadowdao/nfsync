#!/usr/bin/env bash
# Runs the consul source, watch trigger and publish integration tests (build
# tag consulintegration) against a real Consul agent (`make
# consul-integration`). Everything runs in Docker on a private network, so it
# works when the Docker daemon is remote or belongs to the host of a dev/CI
# container (published ports would not be reachable on localhost there).
# Nothing is built on the host.
#
# Consul runs in dev mode (`consul agent -dev -client 0.0.0.0`, in-memory,
# single server) with ACLs enabled and default-deny, so the tests exercise
# real key_prefix read/write policies; the management token is random per
# run.
#
# Containers and the network are named nfsync-consul-it-<pid>* and removed
# on exit. Images are pulled only when missing locally and are never
# removed, so that is left to the caller.
#
# Environment:
#   NFSYNC_CONSUL_IMAGE        Consul image (default hashicorp/consul:2.1.1)
#   NFSYNC_CONSUL_GO_IMAGE     image running the tests (default golang:1.27)
#   NFSYNC_CONSUL_MODCACHE_VOLUME optional docker volume used as the Go module
#                              cache (speeds up reruns)
#   NFSYNC_CONSUL_WAIT         seconds to wait for Consul (default 120)
#   NFSYNC_CONSUL_RUN          optional `go test -run` regexp
#
# Exit status is the tests' exit status.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
consul_image=${NFSYNC_CONSUL_IMAGE:-hashicorp/consul:2.1.1}
go_image=${NFSYNC_CONSUL_GO_IMAGE:-golang:1.27}
wait_secs=${NFSYNC_CONSUL_WAIT:-120}
name=nfsync-consul-it-$$
net=$name
test_name=$name-test
mgmt=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n' | sed -E 's/(.{8})(.{4})(.{4})(.{4})(.{12})/\1-\2-\3-\4-\5/')

cleanup() {
	# -v: the consul image declares VOLUME /consul/data (anonymous volume).
	docker rm -f -v "$test_name" "$name" >/dev/null 2>&1 || true
	docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cache=()
if [[ -n "${NFSYNC_CONSUL_MODCACHE_VOLUME:-}" ]]; then
	cache=(-v "${NFSYNC_CONSUL_MODCACHE_VOLUME}:/go/pkg/mod")
fi

docker network create "$net" >/dev/null
echo "consul-it: starting $consul_image (dev mode, ACLs on)"
# The image's entrypoint writes CONSUL_LOCAL_CONFIG into its config dir.
docker run -d --rm --name "$name" --network "$net" --network-alias consul \
	-e "CONSUL_LOCAL_CONFIG={\"acl\":{\"enabled\":true,\"default_policy\":\"deny\",\"tokens\":{\"initial_management\":\"$mgmt\",\"agent\":\"$mgmt\"}}}" \
	"$consul_image" agent -dev -client 0.0.0.0 >/dev/null

deadline=$((SECONDS + wait_secs))
# Ready when a leader is elected and the management token works.
until docker exec -e "CONSUL_HTTP_TOKEN=$mgmt" "$name" consul kv get -recurse nfsync-it-ready/ >/dev/null 2>&1; do
	if [[ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" != true ]]; then
		echo "consul-it: Consul container exited" >&2
		exit 1
	fi
	if ((SECONDS > deadline)); then
		echo "consul-it: Consul not ready after ${wait_secs}s:" >&2
		docker logs --tail 50 "$name" >&2 || true
		exit 1
	fi
	sleep 1
done
echo "consul-it: Consul $(docker exec "$name" consul version | head -1) is up"

# shellcheck disable=SC2016 # expanded inside the container
script='
set -eu
run=()
if [ -n "$NFSYNC_CONSUL_RUN" ]; then run=(-run "$NFSYNC_CONSUL_RUN"); fi
go version
go test -tags consulintegration -count=1 -v "${run[@]}" ./internal/source/consulsrc/... ./internal/build/...
'
docker create --name "$test_name" --network "$net" "${cache[@]}" -w /src \
	-e CGO_ENABLED=0 \
	-e NFSYNC_CONSUL_ADDR=consul:8500 \
	-e "NFSYNC_CONSUL_MGMT_TOKEN=$mgmt" \
	-e "NFSYNC_CONSUL_RUN=${NFSYNC_CONSUL_RUN:-}" \
	"$go_image" bash -c "$script" >/dev/null
docker cp "$repo/." "$test_name:/src"
docker start -a "$test_name"
