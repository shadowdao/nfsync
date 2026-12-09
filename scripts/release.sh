#!/usr/bin/env bash
# Publishes a tagged release (CI only; see the release job in
# .gitea/workflows/ci.yaml): builds the archives, signs SHA256SUMS with the
# release GPG key, creates the Gitea release and, if GH_RELEASE_TOKEN is set,
# the same release on GitHub (the code and tag reach GitHub through the Gitea
# push mirror). Before any release is created, the multi-arch container
# image is pushed (scripts/container.sh push) and its digests go into the
# release notes; a failed push publishes nothing.
#
# Env: TAG (e.g. v0.1.0), GPG_PRIVATE_KEY, GPG_PASSPHRASE, GITEA_API
# (https://host/api/v1/repos/owner/repo), GITEA_TOKEN, GITHUB_REPO
# (owner/repo), GH_RELEASE_TOKEN (optional); for the image REGISTRY_USER and
# REGISTRY_TOKEN (Gitea registry; default: GITHUB_ACTOR and GITEA_TOKEN),
# GHCR_TOKEN (optional; GHCR skipped without it). See scripts/container.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${TAG:?}" "${GPG_PRIVATE_KEY:?}" "${GPG_PASSPHRASE:?}" "${GITEA_API:?}" "${GITEA_TOKEN:?}"
version=${TAG#v}
case "$version" in *-*) prerelease=true ;; *) prerelease=false ;; esac

./scripts/dist.sh "$version"
sums="dist/nfsync_${version}_SHA256SUMS"

# The CI runner image may lack gpg.
if ! command -v gpg >/dev/null; then
	sudo=""
	[ "$(id -u)" = 0 ] || sudo=sudo
	if command -v apt-get >/dev/null; then
		$sudo apt-get update -qq && $sudo apt-get install -y -qq --no-install-recommends gnupg >/dev/null
	elif command -v dnf >/dev/null; then
		$sudo dnf install -y -q gnupg2
	elif command -v apk >/dev/null; then
		$sudo apk add -q gnupg
	fi
	command -v gpg >/dev/null || { echo "::error::gpg is not available and could not be installed"; exit 1; }
fi

# Sign with a throwaway keyring. Secrets (passphrase, API tokens) only ever
# go to files in this 0700 directory, never into a command line (argv is
# readable by every user on the runner through /proc).
umask 077
GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'gpgconf --kill gpg-agent 2>/dev/null || true; rm -rf "$GNUPGHOME"' EXIT
printf '%s' "$GPG_PASSPHRASE" > "$GNUPGHOME/pass"
# curl -H @file: auth headers without the token in curl's argv.
gitea_auth=$GNUPGHOME/gitea-auth
printf 'Authorization: token %s\n' "$GITEA_TOKEN" > "$gitea_auth"
printf '%s\n' "$GPG_PRIVATE_KEY" | gpg --batch --import 2>/dev/null
gpg --batch --pinentry-mode loopback --passphrase-file "$GNUPGHOME/pass" \
	--detach-sign --output "$sums.sig" "$sums"
gpg --batch --verify "$sums.sig" "$sums"
fpr=$(gpg --batch --with-colons --list-keys | awk -F: '/^fpr/{print $10; exit}')

# Container image, from the zips just built and checked against SHA256SUMS.
container_notes=$GNUPGHOME/container-notes.md
./scripts/container.sh push "$version" "$container_notes"

# This version's CHANGELOG.md section ("## [x.y.z] - date" up to the next
# "## [" heading) goes into the notes.
changes=$(python3 -c 'import sys,re
t=open("CHANGELOG.md").read()
m=re.search(r"^## \[" + re.escape(sys.argv[1]) + r"\][^\n]*\n(.*?)(?=^## \[|^\[[^\]]+\]: |\Z)", t, re.S | re.M)
print(m.group(1).strip() if m else "")' "$version")
[ -n "$changes" ] || echo "::warning::no CHANGELOG.md section for $version"

notes=$(cat <<NOTES
nfsync ${version}: static binaries for Linux amd64 and arm64.

Verify the download (release signing key \`${fpr}\`, also in [docs/release-signing-key.asc](https://github.com/${GITHUB_REPO:-shadowdao/nfsync}/blob/${TAG}/docs/release-signing-key.asc)):

\`\`\`sh
gpg --import release-signing-key.asc
gpg --verify nfsync_${version}_SHA256SUMS.sig nfsync_${version}_SHA256SUMS
sha256sum --ignore-missing -c nfsync_${version}_SHA256SUMS
\`\`\`

\`\`\`
$(cat "$sums")
\`\`\`

$(cat "$container_notes")
${changes:+
## Changes

$changes}
NOTES
)
assets=(dist/*.zip "$sums" "$sums.sig")

json() { python3 -c 'import json,sys; print(json.dumps({"tag_name": sys.argv[1], "name": sys.argv[1], "body": sys.argv[2], "draft": False, "prerelease": sys.argv[3] == "true"}))' "$TAG" "$notes" "$prerelease"; }

# Gitea.
id=$(json | curl -fsS -X POST -H "@$gitea_auth" -H 'Content-Type: application/json' \
	"$GITEA_API/releases" --data-binary @- | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
for f in "${assets[@]}"; do
	curl -fsS -o /dev/null -X POST -H "@$gitea_auth" \
		-F "attachment=@$f" "$GITEA_API/releases/$id/assets?name=$(basename "$f")"
done
echo "Gitea release $TAG published (id $id)"

# GitHub.
if [ -z "${GH_RELEASE_TOKEN:-}" ] || [ -z "${GITHUB_REPO:-}" ]; then
	echo "::warning::GH_RELEASE_TOKEN or GITHUB_REPO not set; GitHub release skipped"
	exit 0
fi
gh_auth=$GNUPGHOME/gh-auth
printf 'Authorization: Bearer %s\n' "$GH_RELEASE_TOKEN" > "$gh_auth"
gh_api() { curl -fsS -H "@$gh_auth" -H 'Accept: application/vnd.github+json' "$@"; }
# Wait for the push mirror to bring the tag across (sync on commit; give it
# up to 10 minutes) so GitHub does not create its own lightweight tag.
for i in $(seq 1 60); do
	if gh_api -o /dev/null "https://api.github.com/repos/$GITHUB_REPO/git/ref/tags/$TAG" 2>/dev/null; then break; fi
	[ "$i" = 60 ] && { echo "::error::tag $TAG did not reach GitHub through the mirror"; exit 1; }
	sleep 10
done
gid=$(json | gh_api -X POST "https://api.github.com/repos/$GITHUB_REPO/releases" --data-binary @- |
	python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
for f in "${assets[@]}"; do
	gh_api -o /dev/null -X POST -H 'Content-Type: application/octet-stream' --data-binary "@$f" \
		"https://uploads.github.com/repos/$GITHUB_REPO/releases/$gid/assets?name=$(basename "$f")"
done
echo "GitHub release $TAG published (id $gid)"
