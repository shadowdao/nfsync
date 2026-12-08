#!/usr/bin/env bash
# Runs the s3 source and publish integration tests (build tag s3integration) against a
# real MinIO server (`make s3-integration`). Everything runs in Docker on a
# private network, so it works when the Docker daemon is remote or belongs
# to the host of a dev/CI container (published ports would not be reachable
# on localhost there). Nothing is built on the host.
#
# MinIO no longer publishes container images (minio/minio was removed from
# Docker Hub, quay.io requires auth), so by default the server is built from
# the official source at a pinned version inside a golang container and run
# from there. Set NFSYNC_S3_MINIO_IMAGE to use a prebuilt MinIO image instead
# (it must accept `server /data` and listen on 9000).
#
# Containers and the network are named nfsync-s3-it-<pid>* and removed on
# exit. No image is pulled unless it is missing locally (golang:1.27 is the
# only one by default); images are never removed, so that is left to the
# caller.
#
# Environment:
#   NFSYNC_S3_GO_IMAGE        image for building/running tests (default golang:1.27)
#   NFSYNC_S3_MINIO_VERSION   MinIO module version built from source
#   NFSYNC_S3_MINIO_IMAGE     optional prebuilt MinIO image (skips the build)
#   NFSYNC_S3_MODCACHE_VOLUME optional docker volume used as the Go module
#                             cache in both containers (speeds up reruns)
#   NFSYNC_S3_WAIT            seconds to wait for MinIO to come up, including
#                             the build (default 900)
#   NFSYNC_S3_RUN             optional `go test -run` regexp
#
# Exit status is the tests' exit status.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
go_image=${NFSYNC_S3_GO_IMAGE:-golang:1.27}
# Last upstream MinIO commit published to the Go module proxy (2026-02-12).
minio_version=${NFSYNC_S3_MINIO_VERSION:-v0.0.0-20260212201848-7aac2a2c5b7c}
wait_secs=${NFSYNC_S3_WAIT:-900}
name=nfsync-s3-it-$$
net=$name
test_name=$name-test
access_key=nfsyncit
secret_key=nfsyncit-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')

cleanup() {
	docker rm -f "$test_name" "$name" >/dev/null 2>&1 || true
	docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cache=()
if [[ -n "${NFSYNC_S3_MODCACHE_VOLUME:-}" ]]; then
	cache=(-v "${NFSYNC_S3_MODCACHE_VOLUME}:/go/pkg/mod")
fi

docker network create "$net" >/dev/null
minio_args=(
	-d --name "$name" --network "$net" --network-alias minio
	-e "MINIO_ROOT_USER=$access_key" -e "MINIO_ROOT_PASSWORD=$secret_key"
)
if [[ -n "${NFSYNC_S3_MINIO_IMAGE:-}" ]]; then
	echo "s3-it: starting $NFSYNC_S3_MINIO_IMAGE"
	docker run "${minio_args[@]}" "$NFSYNC_S3_MINIO_IMAGE" server /data >/dev/null
else
	echo "s3-it: building MinIO $minio_version from source in $go_image (takes a few minutes)"
	# shellcheck disable=SC2016 # expanded inside the container
	docker run "${minio_args[@]}" "${cache[@]}" -e CGO_ENABLED=0 -e "MINIO_VERSION=$minio_version" \
		"$go_image" bash -c 'set -e
go install -trimpath github.com/minio/minio@"$MINIO_VERSION"
echo "minio built"
exec minio server /data' >/dev/null
fi

health='curl -sf -o /dev/null http://minio:9000/minio/health/live'
deadline=$((SECONDS + wait_secs))
until docker run --rm --network "$net" "$go_image" sh -c "$health" >/dev/null 2>&1; do
	if [[ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" != true ]]; then
		echo "s3-it: MinIO container exited:" >&2
		docker logs --tail 50 "$name" >&2 || true
		exit 1
	fi
	if ((SECONDS > deadline)); then
		echo "s3-it: MinIO not ready after ${wait_secs}s:" >&2
		docker logs --tail 50 "$name" >&2 || true
		exit 1
	fi
	sleep 5
done
echo "s3-it: MinIO is up"

# shellcheck disable=SC2016 # expanded inside the container
script='
set -eu
run=()
if [ -n "$NFSYNC_S3_RUN" ]; then run=(-run "$NFSYNC_S3_RUN"); fi
go version
go test -tags s3integration -count=1 -v "${run[@]}" ./internal/source/s3src/... ./internal/build/...
'
docker create --name "$test_name" --network "$net" "${cache[@]}" -w /src \
	-e CGO_ENABLED=0 \
	-e NFSYNC_S3_ENDPOINT=http://minio:9000 \
	-e "AWS_ACCESS_KEY_ID=$access_key" -e "AWS_SECRET_ACCESS_KEY=$secret_key" \
	-e AWS_EC2_METADATA_DISABLED=true \
	-e "NFSYNC_S3_RUN=${NFSYNC_S3_RUN:-}" \
	"$go_image" bash -c "$script" >/dev/null
docker cp "$repo/." "$test_name:/src"
docker start -a "$test_name"
