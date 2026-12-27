#!/bin/sh
# Nexora Agent installer.
#
#   curl -fsSL https://github.com/johnvexcoder/nexora-agent/releases/latest/download/get.sh \
#     | sudo NEXORA_ENROLL_TOKEN=nxe_xxx sh -s -- --dashboard-url https://core.lan/api
#
# Options:
#   --dashboard-url URL     Core API URL ending in /api (required unless already configured)
#   --token-file FILE       enroll with a one-time token from Settings → Agents (or set
#                           NEXORA_ENROLL_TOKEN): the agent gets a client certificate
#   --api-key-file FILE     instead of a token, use an existing agent key (or NEXORA_API_KEY)
#   --version X.Y.Z         release to install (default: latest)
#   --allow-insecure-http   allow plain HTTP to a non-loopback Core (trusted LAN only)
#   --privileged            run as root so SMART and every sensor are readable
#   --docker                give the agent read access to the Docker socket
#   --logs                  send this host's logs: the system journal, and container
#                           logs where the agent can use the Docker socket (--docker)
#   --no-start              install and configure, but don't start the service
#   --tarball               install the static binary even if a package manager exists
#   --allow-unsigned        with cosign installed, still install a release that has no
#                           signature bundle (local or mirrored builds)
#
# The download is verified against the release's SHA256SUMS. If cosign is
# installed, SHA256SUMS must also carry a valid signature from this
# repository's release workflow: a missing or invalid signature stops the
# install (unless --allow-unsigned is given for a missing one).
set -eu

REPO=johnvexcoder/nexora-agent
BASE_URL=${NEXORA_AGENT_BASE_URL:-}
VERSION=latest
DASHBOARD_URL=
KEY_FILE_IN=
TOKEN_FILE_IN=
INSECURE=false
PRIVILEGED=false
DOCKER=false
LOGS=false
START=true
FORCE_TARBALL=false
ALLOW_UNSIGNED=false

die() { echo "nexora-agent: $*" >&2; exit 1; }
say() { echo "nexora-agent: $*"; }

while [ $# -gt 0 ]; do
	case "$1" in
		--dashboard-url) [ $# -ge 2 ] || die "missing value for $1"; DASHBOARD_URL=$2; shift 2 ;;
		--api-key-file) [ $# -ge 2 ] || die "missing value for $1"; KEY_FILE_IN=$2; shift 2 ;;
		--token-file) [ $# -ge 2 ] || die "missing value for $1"; TOKEN_FILE_IN=$2; shift 2 ;;
		--version) [ $# -ge 2 ] || die "missing value for $1"; VERSION=${2#v}; shift 2 ;;
		--allow-insecure-http) INSECURE=true; shift ;;
		--privileged) PRIVILEGED=true; shift ;;
		--docker) DOCKER=true; shift ;;
		--logs) LOGS=true; shift ;;
		--no-start) START=false; shift ;;
		--tarball) FORCE_TARBALL=true; shift ;;
		--allow-unsigned) ALLOW_UNSIGNED=true; shift ;;
		-h|--help) sed -n '2,26p' "$0" 2>/dev/null || true; exit 0 ;;
		*) die "unknown option: $1" ;;
	esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (pipe into 'sudo sh')"
[ "$(uname -s)" = Linux ] || die "only Linux is supported"

# Values end up in an EnvironmentFile: allow a strict URL shape only.
if [ -n "$DASHBOARD_URL" ]; then
	printf '%s' "$DASHBOARD_URL" | grep -Eq '^https?://[][A-Za-z0-9.:-]+/api/?$' \
		|| die "--dashboard-url must be http(s)://HOST[:PORT]/api"
	case "$DASHBOARD_URL" in
		http://localhost[:/]*|http://127.0.0.1[:/]*|http://\[::1\][:/]*) ;;
		http://*) [ "$INSECURE" = true ] || die "plain HTTP sends the agent key unencrypted; use HTTPS or --allow-insecure-http on a trusted LAN" ;;
	esac
fi

KEY=${NEXORA_API_KEY:-}
if [ -n "$KEY_FILE_IN" ]; then
	[ -s "$KEY_FILE_IN" ] || die "key file $KEY_FILE_IN is missing or empty"
	KEY=$(tr -d ' \t\r\n' < "$KEY_FILE_IN")
fi
if [ -n "$KEY" ]; then
	# No regex here: musl/BusyBox cap repeat counts at 255.
	case "$KEY" in *[!A-Za-z0-9_-]*) die "the agent key has invalid characters" ;; esac
	[ "${#KEY}" -le 512 ] || die "the agent key is too long"
fi

TOKEN=${NEXORA_ENROLL_TOKEN:-}
if [ -n "$TOKEN_FILE_IN" ]; then
	[ -s "$TOKEN_FILE_IN" ] || die "token file $TOKEN_FILE_IN is missing or empty"
	TOKEN=$(tr -d ' \t\r\n' < "$TOKEN_FILE_IN")
fi
if [ -n "$TOKEN" ]; then
	[ -z "$KEY" ] || die "use either an enrollment token or an API key, not both"
	case "$TOKEN" in nxe_*) ;; *) die "the enrollment token must start with nxe_" ;; esac
	case "$TOKEN" in *[!A-Za-z0-9_.-]*) die "the enrollment token has invalid characters" ;; esac
	[ "${#TOKEN}" -le 80 ] || die "the enrollment token is too long"
fi

fetch() { # fetch URL DEST
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --proto '=https,http' --retry 3 -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$2" "$1"
	else
		die "curl or wget is required"
	fi
}

case "$(uname -m)" in
	x86_64|amd64) ARCH=amd64; DEB=amd64; RPM=x86_64; APK=x86_64; PAC=x86_64 ;;
	aarch64|arm64) ARCH=arm64; DEB=arm64; RPM=aarch64; APK=aarch64; PAC=aarch64 ;;
	armv7*|armv8l) ARCH=arm7; DEB=armhf; RPM=armv7hl; APK=armv7; PAC=armv7h ;;
	armv6*) ARCH=arm6; DEB=armhf; RPM=armv6hl; APK=armhf; PAC=armv6h ;;
	i386|i486|i586|i686) ARCH=386; DEB=i386; RPM=i386; APK=x86; PAC=i686 ;;
	riscv64) ARCH=riscv64; DEB=riscv64; RPM=riscv64; APK=riscv64; PAC=riscv64 ;;
	*) die "unsupported architecture $(uname -m)" ;;
esac

FORMAT=tar
if [ "$FORCE_TARBALL" = false ]; then
	if command -v dpkg >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then FORMAT=deb
	elif command -v rpm >/dev/null 2>&1 && { command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1 || command -v zypper >/dev/null 2>&1; }; then FORMAT=rpm
	elif command -v apk >/dev/null 2>&1; then FORMAT=apk
	elif command -v pacman >/dev/null 2>&1; then FORMAT=pac
	fi
fi

# The kernel can be 64-bit under a 32-bit userland (Raspberry Pi OS ships a
# 64-bit kernel with its 32-bit image), so for packages ask the package
# manager which architecture it installs instead of trusting uname -m.
case "$FORMAT" in
	deb)
		case "$(dpkg --print-architecture 2>/dev/null)" in
			amd64) ARCH=amd64; DEB=amd64 ;;
			arm64) ARCH=arm64; DEB=arm64 ;;
			armhf) ARCH=arm6; DEB=armhf ;; # the armhf deb is built for ARMv6+VFP, as Raspberry Pi OS is
			i386) ARCH=386; DEB=i386 ;;
			riscv64) ARCH=riscv64; DEB=riscv64 ;;
			armel) die "Debian armel (ARMv5/soft-float) is not supported" ;;
		esac ;;
	apk)
		case "$(apk --print-arch 2>/dev/null)" in
			x86_64) APK=x86_64 ;; aarch64) APK=aarch64 ;; armv7) APK=armv7 ;;
			armhf) APK=armhf ;; x86) APK=x86 ;; riscv64) APK=riscv64 ;;
		esac ;;
	rpm)
		case "$(rpm --eval '%{_arch}' 2>/dev/null)" in
			x86_64) RPM=x86_64 ;; aarch64) RPM=aarch64 ;; armv7hl|armv7hnl) RPM=armv7hl ;;
			i386|i686) RPM=i386 ;; riscv64) RPM=riscv64 ;;
		esac ;;
esac

if [ -z "$BASE_URL" ]; then
	if [ "$VERSION" = latest ]; then
		BASE_URL=https://github.com/$REPO/releases/latest/download
	else
		BASE_URL=https://github.com/$REPO/releases/download/v$VERSION
	fi
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

say "fetching release index from $BASE_URL"
fetch "$BASE_URL/SHA256SUMS" "$TMP/SHA256SUMS"
# Fail closed: whoever can tamper with the download could also drop the
# signature, so a missing bundle is an error, not a reason to skip the check.
if command -v cosign >/dev/null 2>&1; then
	if fetch "$BASE_URL/SHA256SUMS.bundle" "$TMP/SHA256SUMS.bundle" 2>/dev/null; then
		# Only the release workflow, run for a tag, may have signed it.
		cosign verify-blob --bundle "$TMP/SHA256SUMS.bundle" \
			--certificate-identity-regexp "^https://github\\.com/$REPO/\\.github/workflows/release\\.yml@refs/tags/v" \
			--certificate-oidc-issuer https://token.actions.githubusercontent.com \
			"$TMP/SHA256SUMS" >/dev/null 2>&1 || die "SHA256SUMS signature verification failed; refusing to install"
		say "release signature verified"
	elif [ "$ALLOW_UNSIGNED" = true ]; then
		say "warning: this release has no signature bundle; installing anyway (--allow-unsigned)"
	else
		die "this release has no signature bundle (SHA256SUMS.bundle); refusing to install. Use --allow-unsigned only for a build you trust"
	fi
else
	say "note: cosign is not installed, so only checksums are verified (install cosign to also check the release signature)"
fi

case "$FORMAT" in
	deb) PATTERN="_${DEB}\\.deb\$" ;;
	rpm) PATTERN="\\.${RPM}\\.rpm\$" ;;
	apk) PATTERN="_${APK}\\.apk\$" ;;
	pac) PATTERN="-${PAC}\\.pkg\\.tar\\.zst\$" ;;
	tar) PATTERN="_linux_${ARCH}\\.tar\\.gz\$" ;;
esac
FILE=$(awk '{print $2}' "$TMP/SHA256SUMS" | sed 's/^\*//' | grep -E "^nexora-agent[-_]" | grep -E "$PATTERN" | head -n 1)
[ -n "$FILE" ] || die "no $FORMAT package for $ARCH in this release"
case "$FILE" in */*|*..*) die "unexpected file name in SHA256SUMS" ;; esac

say "downloading $FILE"
fetch "$BASE_URL/$FILE" "$TMP/$FILE"
want=$(awk -v f="$FILE" '{ n = $2; sub(/^\*/, "", n); if (n == f) print $1 }' "$TMP/SHA256SUMS")
got=$(sha256sum "$TMP/$FILE" | awk '{print $1}')
[ -n "$want" ] && [ "$want" = "$got" ] || die "checksum mismatch for $FILE"
say "checksum verified"

case "$FORMAT" in
	deb) apt-get install -y "$TMP/$FILE" >/dev/null || dpkg -i "$TMP/$FILE" ;;
	rpm)
		if command -v dnf >/dev/null 2>&1; then dnf install -y "$TMP/$FILE" >/dev/null
		elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive install --allow-unsigned-rpm "$TMP/$FILE" >/dev/null
		else yum install -y "$TMP/$FILE" >/dev/null; fi ;;
	apk) apk add --allow-untrusted "$TMP/$FILE" >/dev/null ;; # verified by SHA256SUMS above
	pac) pacman -U --noconfirm "$TMP/$FILE" >/dev/null ;;
	tar)
		tar -xzf "$TMP/$FILE" -C "$TMP"
		src=$(find "$TMP" -mindepth 1 -maxdepth 1 -type d -name 'nexora-agent-*' | head -n 1)
		[ -n "$src" ] || die "unexpected tarball layout"
		install -m 0755 "$src/nexora-agent" /usr/local/bin/nexora-agent
		install -d -m 0750 /etc/nexora-agent
		[ -f /etc/nexora-agent/agent.env ] || install -m 0640 "$src/agent.env" /etc/nexora-agent/agent.env
		if [ -d /run/systemd/system ]; then
			sed 's#/usr/bin/nexora-agent#/usr/local/bin/nexora-agent#' "$src/systemd/nexora-agent.service" > /etc/systemd/system/nexora-agent.service
			install -D -m 0644 "$src/systemd/privileged.conf" /usr/local/share/nexora-agent/privileged.conf
			install -D -m 0644 "$src/systemd/docker.conf" /usr/local/share/nexora-agent/docker.conf
			if [ -f "$src/systemd/journal.conf" ]; then
				install -D -m 0644 "$src/systemd/journal.conf" /usr/local/share/nexora-agent/journal.conf
			fi
		elif [ -d /etc/init.d ] && command -v openrc-run >/dev/null 2>&1; then
			sed 's#/usr/bin/nexora-agent#/usr/local/bin/nexora-agent#' "$src/openrc/nexora-agent" > /etc/init.d/nexora-agent
			chmod 0755 /etc/init.d/nexora-agent
		fi
		# Same user, directories and permissions as the native packages.
		sh "$src/postinstall.sh" ;;
esac

ENV=/etc/nexora-agent/agent.env
KEYFILE=/etc/nexora-agent/agent-api-key
GROUP=$(id -gn nexora-agent 2>/dev/null || echo root)

set_key() {
	awk -v k="$1" -v v="$2" '
		BEGIN { done = 0 }
		$0 ~ "^#? *" k "=" { if (!done) { print k "=" v; done = 1 } ; next }
		{ print }
		END { if (!done) print k "=" v }
	' "$ENV" > "$ENV.nexora-tmp"
	cat "$ENV.nexora-tmp" > "$ENV"
	rm -f "$ENV.nexora-tmp"
}

[ -n "$DASHBOARD_URL" ] && set_key DASHBOARD_URL "$DASHBOARD_URL"
[ "$INSECURE" = true ] && set_key ALLOW_INSECURE_HTTP true
[ "$LOGS" = true ] && set_key LOG_SHIPPING on
if [ -n "$KEY" ]; then
	( umask 027; printf '%s\n' "$KEY" > "$KEYFILE" )
	chown root:"$GROUP" "$KEYFILE"
	chmod 0640 "$KEYFILE"
	set_key API_KEY_FILE "$KEYFILE"
fi

if [ -n "$TOKEN" ]; then
	BIN=$(command -v nexora-agent 2>/dev/null || echo /usr/local/bin/nexora-agent)
	( umask 077; printf '%s\n' "$TOKEN" > "$TMP/enroll-token" )
	set -- --token-file "$TMP/enroll-token" --config "$ENV"
	[ "$INSECURE" = true ] && set -- "$@" --allow-insecure-http
	"$BIN" enroll "$@" || die "enrollment failed (see above); nothing was started"
	rm -f "$TMP/enroll-token"
fi

# Configure whichever service definition the package installed; systemd
# needn't be running (a chroot, a container, an image being prepared).
INIT=none
if [ -f /usr/lib/systemd/system/nexora-agent.service ] || [ -f /etc/systemd/system/nexora-agent.service ]; then
	INIT=systemd
elif [ -f /etc/init.d/nexora-agent ]; then
	INIT=openrc
fi
if [ "$DOCKER" = true ] && ! getent group docker >/dev/null 2>&1; then
	say "warning: no 'docker' group on this host; skipping --docker"
	DOCKER=false
fi
case "$INIT" in
	systemd)
		dropins=/etc/systemd/system/nexora-agent.service.d
		share=/usr/share/nexora-agent; [ -d "$share" ] || share=/usr/local/share/nexora-agent
		install -d "$dropins"
		[ "$PRIVILEGED" = true ] && install -m 0644 "$share/privileged.conf" "$dropins/privileged.conf"
		[ "$DOCKER" = true ] && install -m 0644 "$share/docker.conf" "$dropins/docker.conf"
		if [ "$LOGS" = true ]; then
			# systemd refuses to start a unit that names a missing group
			if ! getent group systemd-journal >/dev/null 2>&1; then
				say "warning: no 'systemd-journal' group on this host; the system journal is not sent"
			elif [ ! -f "$share/journal.conf" ]; then
				say "warning: this agent version can't send logs; install a newer one"
			else
				install -m 0644 "$share/journal.conf" "$dropins/journal.conf"
			fi
		fi
		[ -d /run/systemd/system ] && systemctl daemon-reload ;;
	openrc)
		[ "$LOGS" = true ] && say "note: this host has no systemd journal; only container logs are sent"
		if [ "$PRIVILEGED" = true ]; then
			install -d /etc/conf.d
			printf 'NEXORA_AGENT_USER=root\nNEXORA_AGENT_GROUP=root\n' > /etc/conf.d/nexora-agent
		fi
		[ "$DOCKER" = true ] && { addgroup nexora-agent docker 2>/dev/null || usermod -aG docker nexora-agent; } ;;
esac

if ! grep -Eq '^DASHBOARD_URL=.+' "$ENV" || [ ! -s "$KEYFILE" ]; then
	say "installed. Set DASHBOARD_URL in $ENV and the key in $KEYFILE, then start the service."
	exit 0
fi

if [ "$START" = true ]; then
	if [ "$INIT" = systemd ] && [ -d /run/systemd/system ]; then
		systemctl enable nexora-agent >/dev/null 2>&1
		systemctl restart nexora-agent
		say "running. Check it with: nexora-agent diagnose"
	elif [ "$INIT" = openrc ] && command -v rc-service >/dev/null 2>&1; then
		rc-update add nexora-agent default >/dev/null 2>&1 || true
		rc-service nexora-agent restart >/dev/null
		say "running. Check it with: nexora-agent diagnose"
	else
		say "installed and configured, but no running init system was found to start it"
	fi
else
	case "$INIT" in
		openrc) say "installed and configured; start it with: rc-update add nexora-agent default && rc-service nexora-agent start" ;;
		*) say "installed and configured; start it with: systemctl enable --now nexora-agent" ;;
	esac
fi
