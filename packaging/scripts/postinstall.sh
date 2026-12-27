#!/bin/sh
# Nexora Agent post-install (deb, rpm, apk, archlinux). POSIX sh.
set -e

USER_NAME=nexora-agent
CONF_DIR=/etc/nexora-agent
STATE_DIR=/var/lib/nexora-agent
ENV_FILE=$CONF_DIR/agent.env
KEY_FILE=$CONF_DIR/agent-api-key
LEGACY_CONF_DIR=/etc/homelab-agent
LEGACY_STATE_DIR=/var/lib/homelab-agent

nologin=/usr/sbin/nologin
[ -x "$nologin" ] || nologin=/sbin/nologin
[ -x "$nologin" ] || nologin=/bin/false

if ! getent group "$USER_NAME" >/dev/null 2>&1; then
	if command -v groupadd >/dev/null 2>&1; then
		groupadd --system "$USER_NAME"
	else
		addgroup -S "$USER_NAME"
	fi
fi
if ! getent passwd "$USER_NAME" >/dev/null 2>&1; then
	if command -v useradd >/dev/null 2>&1; then
		useradd --system --gid "$USER_NAME" --no-create-home --home-dir "$STATE_DIR" \
			--shell "$nologin" --comment "Nexora Agent" "$USER_NAME"
	else
		adduser -S -D -H -h "$STATE_DIR" -s "$nologin" -G "$USER_NAME" -g "Nexora Agent" "$USER_NAME"
	fi
fi

install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" "$STATE_DIR"
install -d -m 0750 -o root -g "$USER_NAME" "$CONF_DIR"
[ -f "$ENV_FILE" ] && chown root:"$USER_NAME" "$ENV_FILE" && chmod 0640 "$ENV_FILE"
[ -f "$KEY_FILE" ] && chown root:"$USER_NAME" "$KEY_FILE" && chmod 0640 "$KEY_FILE"

# set_key KEY VALUE FILE: replace (or uncomment, or append) KEY=VALUE in place,
# keeping the file's owner and mode.
set_key() {
	awk -v k="$1" -v v="$2" '
		BEGIN { done = 0 }
		$0 ~ "^#? *" k "=" { if (!done) { print k "=" v; done = 1 } ; next }
		{ print }
		END { if (!done) print k "=" v }
	' "$3" > "$3.nexora-tmp"
	cat "$3.nexora-tmp" > "$3"
	rm -f "$3.nexora-tmp"
}

# legacy_value KEY: value of KEY in the legacy env file, if it is plain.
legacy_value() {
	v=$(grep -E "^$1=" "$LEGACY_CONF_DIR/agent.env" 2>/dev/null | tail -n 1 | cut -d= -f2-)
	if printf '%s' "$v" | grep -Eq '^[][A-Za-z0-9_.:/-]*$'; then
		printf '%s' "$v"
	fi
}

# legacy_json KEY PATTERN FILE: a value in a small JSON file, if it looks right.
legacy_json() {
	head -c 4096 "$3" 2>/dev/null | tr -d '\n' | sed -n "s/.*\"$1\" *: *\"\{0,1\}\($2\)\"\{0,1\} *[,}].*/\\1/p"
}

# put CONTENT FILE INSTALL-OPTIONS…: write a file in one step. The content
# waits in a directory only root can write to.
put() {
	put_what=$1
	put_where=$2
	shift 2
	( umask 077; printf '%s\n' "$put_what" > "$CONF_DIR/.nexora-tmp" )
	install "$@" "$CONF_DIR/.nexora-tmp" "$put_where"
	rm -f "$CONF_DIR/.nexora-tmp"
}

# One-time migration from the Node.js agent (homelab-agent): reuse its
# Core URL, key and node identity so the host keeps the same identity.
configured=$(grep -E '^DASHBOARD_URL=.+' "$ENV_FILE" 2>/dev/null || true)
if [ -z "$configured" ] && [ -r "$LEGACY_CONF_DIR/agent.env" ]; then
	url=$(legacy_value DASHBOARD_URL)
	if [ -n "$url" ]; then
		set_key DASHBOARD_URL "$url" "$ENV_FILE"
		for k in ALLOW_INSECURE_HTTP POLL_INTERVAL EVENT_CHECK_INTERVAL LOG_LEVEL HOST_ID HOST_NAME PROTOCOL_VERSION; do
			v=$(legacy_value "$k")
			[ -n "$v" ] && set_key "$k" "$v" "$ENV_FILE"
		done
		legacy_key=$(legacy_value API_KEY_FILE)
		[ -n "$legacy_key" ] || legacy_key=$LEGACY_CONF_DIR/agent-api-key
		# The old agent's user can write some of these files, and could have made
		# one a link to a file that only root may read. So nothing is copied:
		# what looks like a key or a node id is taken over, anything else isn't.
		if [ -f "$legacy_key" ] && [ ! -s "$KEY_FILE" ]; then
			key=$(head -c 1024 "$legacy_key" | tr -d ' \t\r\n')
			case "$key" in
				''|*[!A-Za-z0-9_-]*) echo "nexora-agent: $legacy_key holds no agent key; it was not taken over." ;;
				*) if [ "${#key}" -le 512 ]; then put "$key" "$KEY_FILE" -m 0640 -o root -g "$USER_NAME"; fi ;;
			esac
		fi
		set_key API_KEY_FILE "$KEY_FILE" "$ENV_FILE"
		old_id=$LEGACY_STATE_DIR/node-id.json
		if [ -f "$old_id" ] && [ ! -e "$STATE_DIR/node-id.json" ]; then
			id=$(legacy_json nodeId '[A-Za-z0-9][A-Za-z0-9._:-]*' "$old_id")
			from=$(legacy_json source '[a-z]*' "$old_id")
			at=$(legacy_json persistedAt '[0-9][0-9]*' "$old_id")
			case "$from" in configured|derived|rotated|core) ;; *) from=derived ;; esac
			if [ -n "$id" ] && [ "${#id}" -le 128 ]; then
				put "{\"nodeId\":\"$id\",\"source\":\"$from\",\"persistedAt\":${at:-0}}" "$STATE_DIR/node-id.json" -m 0600 -o "$USER_NAME" -g "$USER_NAME"
			else
				echo "nexora-agent: $old_id holds no usable node id; this host gets a new one."
			fi
		fi
		echo "nexora-agent: imported settings, key and node identity from $LEGACY_CONF_DIR."
		echo "nexora-agent: stop the old agent before starting this one:  systemctl disable --now homelab-agent"
	fi
fi

if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
	# Upgrades restart a running agent; fresh installs are never auto-started.
	systemctl try-restart nexora-agent.service >/dev/null 2>&1 || true
	# Jobs it has started (this very update, maybe) carry on.
	systemctl try-restart nexora-agent-operator.service >/dev/null 2>&1 || true
	if ! systemctl is-enabled --quiet nexora-agent.service 2>/dev/null; then
		echo "nexora-agent: set DASHBOARD_URL in $ENV_FILE and the key in $KEY_FILE, then run:"
		echo "nexora-agent:   systemctl enable --now nexora-agent"
	fi
elif command -v rc-service >/dev/null 2>&1; then
	if rc-service -q nexora-agent-operator status >/dev/null 2>&1; then
		rc-service nexora-agent-operator restart >/dev/null 2>&1 || true
	fi
	if rc-service -q nexora-agent status >/dev/null 2>&1; then
		rc-service nexora-agent restart >/dev/null 2>&1 || true
	else
		echo "nexora-agent: set DASHBOARD_URL in $ENV_FILE and the key in $KEY_FILE, then run:"
		echo "nexora-agent:   rc-update add nexora-agent default && rc-service nexora-agent start"
	fi
fi
exit 0
