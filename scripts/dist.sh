#!/usr/bin/env bash
# Builds release archives the way HashiCorp ships Terraform: one zip per
# platform containing the static binary (plus LICENSE), and a SHA256SUMS
# file. Output: dist/nfsync_<version>_linux_<arch>.zip, dist/nfsync_<version>_SHA256SUMS,
# and dist/nfsync-skill_<version>.zip: the Claude skill (skills/nfsync), a zip
# with the nfsync/ folder at its root, as Claude Code and claude.ai install it.
#
# Archives are reproducible: file timestamps come from the commit time and
# the binaries are built with -trimpath and no VCS stamping.
#
# Usage: scripts/dist.sh [version]   (default: git describe, without a leading "v")
set -euo pipefail
cd "$(dirname "$0")/.."

version=${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
version=${version#v}
epoch=$(git log -1 --format=%ct 2>/dev/null || date +%s)
out=dist
rm -rf "$out" && mkdir -p "$out"

for arch in amd64 arm64; do
	work=$(mktemp -d)
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false \
		-ldflags "-s -w -X main.version=$version" -o "$work/nfsync" ./cmd/nfsync
	cp LICENSE "$work/LICENSE"
	zipname="$out/nfsync_${version}_linux_${arch}.zip"
	python3 -I - "$zipname" "$epoch" "$work" <<'PY'
import os, sys, time, zipfile
name, epoch, src = sys.argv[1], int(sys.argv[2]), sys.argv[3]
stamp = time.gmtime(max(epoch, 315532800))[:6]  # zip can't store dates before 1980
with zipfile.ZipFile(name, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for f, mode in (("nfsync", 0o755), ("LICENSE", 0o644)):
        info = zipfile.ZipInfo(f, date_time=stamp)
        info.external_attr = (0o100000 | mode) << 16  # regular file + permissions
        info.compress_type = zipfile.ZIP_DEFLATED
        info.create_system = 3  # unix, so the permissions are honored by unzip
        with open(os.path.join(src, f), "rb") as fh:
            z.writestr(info, fh.read())
PY
	rm -rf "$work"
done

python3 -I - "$out/nfsync-skill_${version}.zip" "$epoch" skills <<'PY'
import os, sys, time, zipfile
name, epoch, root = sys.argv[1], int(sys.argv[2]), sys.argv[3]
stamp = time.gmtime(max(epoch, 315532800))[:6]
files = sorted(
    os.path.relpath(os.path.join(d, f), root)
    for d, _, fs in os.walk(os.path.join(root, "nfsync")) for f in fs)
with zipfile.ZipFile(name, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for f in files:
        info = zipfile.ZipInfo(f, date_time=stamp)
        info.external_attr = (0o100000 | 0o644) << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        info.create_system = 3
        with open(os.path.join(root, f), "rb") as fh:
            z.writestr(info, fh.read())
PY

(cd "$out" && sha256sum nfsync_"${version}"_linux_*.zip nfsync-skill_"${version}".zip > "nfsync_${version}_SHA256SUMS")
cat "$out/nfsync_${version}_SHA256SUMS"
