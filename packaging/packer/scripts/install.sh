#!/bin/bash
# Runs as root on the Packer build instance (AL2023). Inputs come from the
# environment (see the shell provisioner in nfsync-proxy.pkr.hcl); uploaded
# files are in /tmp/nfsync-build.
set -euo pipefail
set -x

b=/tmp/nfsync-build
cd "$b"
v=$NFSYNC_VERSION

case "$(uname -m)" in
aarch64) [ "$ARCH" = arm64 ] ;;
x86_64) [ "$ARCH" = amd64 ] ;;
*) false ;;
esac || { echo "build instance is $(uname -m), expected $ARCH" >&2; exit 1; }

# --- Packages ---------------------------------------------------------------
# HAProxy pinned to an exact version so the AMI's tag is true. unzip for the
# release archive; gnupg2 (AL2023 ships gnupg2-minimal, which has gpg) for
# the signature.
dnf install -y "haproxy-${HAPROXY_VERSION}" unzip
got=$(rpm -q --qf '%{VERSION}' haproxy)
[ "$got" = "$HAPROXY_VERSION" ] || { echo "installed HAProxy $got, wanted $HAPROXY_VERSION" >&2; exit 1; }
# Don't let a later "dnf upgrade" on a host change it behind the AMI's back.
dnf install -y 'dnf-command(versionlock)' && dnf versionlock add haproxy

# --- nfsync release ----------------------------------------------------------
zip="nfsync_${v}_linux_${ARCH}.zip"
sums="nfsync_${v}_SHA256SUMS"
if [ "$NFSYNC_SOURCE" = github ]; then
	base="https://github.com/${GITHUB_REPO}/releases/download/v${v}"
	for f in "$zip" "$sums" "$sums.sig"; do
		curl -fsSL --retry 5 -o "$f" "$base/$f"
	done
	NFSYNC_SUMS=$sums NFSYNC_SIG=$sums.sig
else
	# Dev build: the uploaded zip, with optional checksums and signature.
	if [ "$NFSYNC_ZIP" != "$zip" ]; then
		cp -- "$NFSYNC_ZIP" "$zip"
	fi
fi

verify_sig() {
	export GNUPGHOME="$b/gnupg"
	install -d -m 0700 "$GNUPGHOME"
	# --no-autostart: AL2023's gnupg2-minimal has no gpg-agent, and without
	# it a plain --import exits 2 after importing the key.
	gpg --batch --no-autostart --import "$SIGNING_KEY"
	status=$(gpg --batch --no-autostart --status-fd 1 --verify "$1" "$2" 2>/dev/null || true)
	# VALIDSIG <fpr-of-signing-(sub)key> ... <primary-key-fpr>: require the
	# expected fingerprint, whatever else ends up in the keyring.
	if ! grep -Eq "^\[GNUPG:\] VALIDSIG .*\b${SIGNING_KEY_FPR}\b" <<<"$status"; then
		echo "signature on $2 is not a valid signature by $SIGNING_KEY_FPR" >&2
		echo "$status" >&2
		exit 1
	fi
	echo "signature OK: $2 signed by $SIGNING_KEY_FPR"
}

if [ -n "${NFSYNC_SIG:-}" ]; then
	[ -n "${NFSYNC_SUMS:-}" ] || { echo "a signature needs the SHA256SUMS file" >&2; exit 1; }
	verify_sig "$NFSYNC_SIG" "$NFSYNC_SUMS"
fi
if [ -n "${NFSYNC_SUMS:-}" ]; then
	# The zip must be listed: --ignore-missing alone would accept a SUMS file
	# that doesn't mention it.
	grep -q "  ${zip}\$" "$NFSYNC_SUMS" || { echo "$zip is not listed in $NFSYNC_SUMS" >&2; exit 1; }
	sha256sum --ignore-missing -c "$NFSYNC_SUMS"
else
	echo "WARNING: no SHA256SUMS given; $zip is not verified (dev build)" >&2
fi

unzip -o "$zip" nfsync LICENSE -d "$b/unz"
install -m 0755 "$b/unz/nfsync" /usr/bin/nfsync
install -D -m 0644 "$b/unz/LICENSE" /usr/share/licenses/nfsync/LICENSE
got=$(/usr/bin/nfsync version)
case "$got" in
*"$v"*) ;;
*) echo "nfsync reports '$got', expected $v" >&2; exit 1 ;;
esac

# --- systemd units -----------------------------------------------------------
install -m 0644 "$b/systemd/nfsync.service" "$b/systemd/nfsync-baseline.service" /etc/systemd/system/
install -D -m 0644 "$b/systemd/nfsync.service.d/proxy.conf" /etc/systemd/system/nfsync.service.d/proxy.conf
install -D -m 0644 "$b/systemd/haproxy.service.d/nfsync.conf" /etc/systemd/system/haproxy.service.d/nfsync.conf
install -D -m 0644 "$b/files/require-config.conf" /etc/systemd/system/nfsync.service.d/10-require-config.conf
install -D -m 0644 "$b/files/require-config.conf" /etc/systemd/system/nfsync-baseline.service.d/10-require-config.conf
sed "s/@HAPROXY_NOFILE@/${HAPROXY_NOFILE}/" "$b/files/haproxy-ami.conf" >/etc/systemd/system/haproxy.service.d/20-nfsync-ami.conf
chmod 0644 /etc/systemd/system/haproxy.service.d/20-nfsync-ami.conf
install -m 0755 "$b/files/nfsync-configure" /usr/local/sbin/nfsync-configure

# No agent config in the image (see require-config.conf). The directory
# exists so user data only has to write the file.
install -d -m 0700 /etc/nfsync
rm -f /etc/nfsync/agent.json
install -d -m 0755 /etc/haproxy/nfsync
# The AL2023 unit also loads $CFGDIR (/etc/haproxy/conf.d): anything there
# would be merged into nfsync's config. Keep it empty.
install -d -m 0755 /etc/haproxy/conf.d
find /etc/haproxy/conf.d -mindepth 1 -delete

# SELinux is permissive on AL2023 by default; if someone enforces it, HAProxy
# must still reach backends on any port.
if command -v selinuxenabled >/dev/null && selinuxenabled; then
	setsebool -P haproxy_connect_any 1
fi

# --- Kernel tuning (docs/aws-nlb-proxy.md, Sizing) ----------------------------
echo nf_conntrack >/etc/modules-load.d/nfsync-proxy.conf
cat >/etc/sysctl.d/90-nfsync-proxy.conf <<EOF
# nfsync proxy host: two conntrack entries per proxied connection plus TIME_WAIT.
net.netfilter.nf_conntrack_max = ${CONNTRACK_MAX}
EOF

systemctl daemon-reload
systemctl enable haproxy.service nfsync-baseline.service nfsync.service
# Nothing may be running from the build: no config, so nothing should have.
systemctl is-active nfsync.service nfsync-baseline.service haproxy.service || true

# --- Show what was baked (build log) ------------------------------------------
# Not "haproxy -vv | head -1": head exits after one line, haproxy gets
# SIGPIPE, and with pipefail the build fails (exit 141) depending on timing.
haproxy -v
nfsync version
systemctl cat haproxy.service nfsync.service nfsync-baseline.service
