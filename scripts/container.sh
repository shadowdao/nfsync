#!/usr/bin/env bash
# Builds the nfsync container image (packaging/container/Dockerfile) from the
# release zips that scripts/dist.sh wrote to dist/, so the binary in the
# image is byte-identical to the one listed in the signed SHA256SUMS.
#
# Usage:
#   scripts/container.sh load  VERSION [PLATFORM]   build one platform into the local
#                                                   docker image store as nfsync:VERSION
#                                                   (PLATFORM default: the host's)
#   scripts/container.sh build VERSION              build linux/amd64 + linux/arm64, push
#                                                   nothing (checks the multi-arch build)
#   scripts/container.sh push  VERSION [NOTES_FILE] release (CI): build both platforms,
#                                                   push by digest, then tag; writes a
#                                                   markdown section with the digests to
#                                                   NOTES_FILE
#
# Run scripts/dist.sh VERSION first. No QEMU is needed: the only RUN step
# runs on the build host. build and push use a temporary docker-container
# buildx builder, removed on exit.
#
# Environment for push:
#   GHCR_IMAGE      default ghcr.io/shadowdao/nfsync (the public image)
#   GHCR_USER       default shadowdao
#   GHCR_TOKEN      classic PAT with write:packages; GHCR is skipped with a
#                   warning when unset
#   GITEA_IMAGE     optional second registry (e.g. a private Gitea mirror);
#                   skipped when unset
#   REGISTRY_USER   its user (default: $GITHUB_ACTOR)
#   REGISTRY_TOKEN  its token with write:package (default: $GITEA_TOKEN)
# At least one registry must be configured.
#   EXTRA_TAGS      optional space-separated extra tags (tests)
#
# Tags: VERSION always; MAJOR.MINOR and latest only for releases without a
# pre-release suffix (VERSION without "-").
set -euo pipefail
cd "$(dirname "$0")/.."

cmd=${1:-}
version=${2:-}
version=${version#v}
[ -n "$cmd" ] && [ -n "$version" ] || { sed -n '2,30p' "$0" >&2; exit 2; }
for f in "dist/nfsync_${version}_SHA256SUMS" "dist/nfsync_${version}_linux_amd64.zip" "dist/nfsync_${version}_linux_arm64.zip"; do
	[ -f "$f" ] || { echo "container.sh: $f missing; run scripts/dist.sh $version first" >&2; exit 1; }
done

docker buildx version >/dev/null 2>&1 || { echo "container.sh: docker buildx is required (docker-buildx-plugin)" >&2; exit 1; }

dockerfile=packaging/container/Dockerfile
revision=$(git rev-parse HEAD 2>/dev/null || echo unknown)
# Reproducible image: layer and config timestamps from the commit time.
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}
export SOURCE_DATE_EPOCH
common=(-f "$dockerfile" --build-arg "VERSION=$version" --build-arg "REVISION=$revision"
	--provenance=false --sbom=false)
# GHCR links a multi-arch package to its repository (and shows the
# description and licence) only from annotations on the image index; the
# Dockerfile LABELs end up in the per-platform configs, which it ignores.
src_url="https://github.com/${GITHUB_REPO:-shadowdao/nfsync}"
index_ann=(--annotation "index:org.opencontainers.image.source=$src_url"
	--annotation "index:org.opencontainers.image.description=Keeps nftables IP allow/deny lists in sync from a signed source"
	--annotation "index:org.opencontainers.image.licenses=Apache-2.0")

builder=""
cleanup() {
	if [ -n "$builder" ]; then docker buildx rm --force "$builder" >/dev/null 2>&1 || true; fi
	if [ -n "${DOCKER_CONFIG_TMP:-}" ]; then rm -rf "$DOCKER_CONFIG_TMP"; fi
}
trap cleanup EXIT

new_builder() {
	builder=nfsync-release-$$
	docker buildx create --name "$builder" --driver docker-container --bootstrap >/dev/null
}

case "$cmd" in
load)
	platform=${3:-linux/$(docker version --format '{{.Server.Arch}}')}
	docker buildx build "${common[@]}" --platform "$platform" --load -t "nfsync:$version" dist/
	echo "loaded nfsync:$version ($platform)"
	;;
build)
	new_builder
	docker buildx build --builder "$builder" "${common[@]}" --platform linux/amd64,linux/arm64 "${index_ann[@]}" \
		--output type=image,push=false,rewrite-timestamp=true dist/
	;;
push)
	notes=${3:-/dev/null}
	gitea_image=${GITEA_IMAGE:-}
	ghcr_image=${GHCR_IMAGE:-ghcr.io/shadowdao/nfsync}

	# Credentials go to a throwaway docker config, never the user's.
	DOCKER_CONFIG_TMP=$(mktemp -d)
	if [ -d "${DOCKER_CONFIG:-$HOME/.docker}/cli-plugins" ]; then
		ln -s "${DOCKER_CONFIG:-$HOME/.docker}/cli-plugins" "$DOCKER_CONFIG_TMP/cli-plugins"
	fi
	export DOCKER_CONFIG=$DOCKER_CONFIG_TMP
	images=()
	if [ -n "${GHCR_TOKEN:-}" ]; then
		printf '%s' "$GHCR_TOKEN" | docker login "${ghcr_image%%/*}" -u "${GHCR_USER:-shadowdao}" --password-stdin >/dev/null
		images+=("$ghcr_image")
	else
		echo "::warning::GHCR_TOKEN not set; image not pushed to $ghcr_image"
	fi
	if [ -n "$gitea_image" ]; then
		user=${REGISTRY_USER:-${GITHUB_ACTOR:-}}
		token=${REGISTRY_TOKEN:-${GITEA_TOKEN:-}}
		[ -n "$user" ] && [ -n "$token" ] || { echo "::error::REGISTRY_USER/REGISTRY_TOKEN (or GITHUB_ACTOR/GITEA_TOKEN) needed to push to ${gitea_image%%/*}"; exit 1; }
		printf '%s' "$token" | docker login "${gitea_image%%/*}" -u "$user" --password-stdin >/dev/null
		images+=("$gitea_image")
	fi
	[ ${#images[@]} -gt 0 ] || { echo "::error::no registry configured (GHCR_TOKEN and/or GITEA_IMAGE)"; exit 1; }

	tags=("$version")
	case "$version" in
	*-*) ;;
	*) tags+=("$(echo "$version" | cut -d. -f1,2)" latest) ;;
	esac
	# shellcheck disable=SC2206 # word splitting intended
	tags+=(${EXTRA_TAGS:-})

	# One build, pushed untagged (by digest) to every registry; tags are
	# added afterwards, so a failed build or push publishes no tag.
	new_builder
	meta=$DOCKER_CONFIG_TMP/meta.json
	names=$(IFS=,; echo "${images[*]}")
	docker buildx build --builder "$builder" "${common[@]}" --platform linux/amd64,linux/arm64 "${index_ann[@]}" \
		--output "type=image,\"name=$names\",push-by-digest=true,name-canonical=true,push=true,rewrite-timestamp=true" \
		--metadata-file "$meta" dist/
	digest=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["containerimage.digest"])' "$meta")
	case "$digest" in sha256:*) ;; *) echo "::error::no image digest in build metadata"; exit 1 ;; esac

	for img in "${images[@]}"; do
		targs=()
		for t in "${tags[@]}"; do targs+=(-t "$img:$t"); done
		docker buildx imagetools create --builder "$builder" "${targs[@]}" "$img@$digest"
		# Tagging must not have rewritten the index.
		got=$(docker buildx imagetools inspect --builder "$builder" "$img:$version" --format '{{json .Manifest}}' |
			python3 -c 'import json,sys; print(json.load(sys.stdin)["digest"])')
		[ "$got" = "$digest" ] || { echo "::error::$img:$version is $got, expected $digest"; exit 1; }
		echo "pushed $img:{$(IFS=,; echo "${tags[*]}")} = $digest"
	done

	platforms=$(docker buildx imagetools inspect --builder "$builder" "${images[0]}@$digest" --raw |
		python3 -c 'import json,sys
for m in json.load(sys.stdin)["manifests"]:
    p = m["platform"]
    print("  %s/%s %s" % (p["os"], p["architecture"], m["digest"]))')
	{
		# Only the first (public) registry goes into the notes; any other
		# registry holds the same digest.
		echo "Container image (linux/amd64, linux/arm64):"
		echo
		echo '```'
		echo "${images[0]}:$version"
		echo
		echo "index $digest"
		echo "$platforms"
		echo '```'
		echo
		echo "Pin by digest, e.g. \`${images[0]}@$digest\`. The binary in the image is the one in the zips above; see [docs/kubernetes.md](https://github.com/${GITHUB_REPO:-shadowdao/nfsync}/blob/v${version}/docs/kubernetes.md#verifying-the-image) to check it against SHA256SUMS."
	} > "$notes"
	;;
*)
	sed -n '2,30p' "$0" >&2
	exit 2
	;;
esac
