#!/usr/bin/env bash
set -euo pipefail

# Install the reviewed local tag, never fetch or build an unreviewed moving branch.
INSTALL_DIR=/opt/homelab-agent
SERVICE_NAME=homelab-agent
CONFIG_DIR=/etc/homelab-agent
STATE_DIR=/var/lib/homelab-agent
DASHBOARD_URL=''
API_KEY_FILE=''
VERSION=''
ALLOW_INSECURE_HTTP=false
RUN_USER=nexora-agent

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dashboard-url|--api-key-file|--version)
      [[ $# -ge 2 ]] || { echo "Missing value for $1"; exit 1; }
      case "$1" in
        --dashboard-url) DASHBOARD_URL="$2";;
        --api-key-file) API_KEY_FILE="$2";;
        --version) VERSION="$2";;
      esac
      shift 2;;
    --allow-insecure-http) ALLOW_INSECURE_HTTP=true; shift;;
    --privileged-host) RUN_USER=root; shift;;
    *) echo "Unknown argument: $1"; exit 1;;
  esac
done

[[ $EUID -eq 0 ]] || { echo 'Run with sudo on a systemd Linux host.'; exit 1; }
[[ -n "$DASHBOARD_URL" && -n "$API_KEY_FILE" && -n "$VERSION" ]] || {
  echo 'Usage: sudo ./install.sh --version TAG --dashboard-url https://HOST/api --api-key-file /secure/key [--allow-insecure-http] [--privileged-host]'; exit 1;
}
# Values are written to a systemd EnvironmentFile; reject metacharacters/newlines.
[[ "$DASHBOARD_URL" =~ ^https?://[a-zA-Z0-9.:[\]-]+/api/?$ ]] || { echo 'Use an http(s) host URL ending in /api, with an optional port.'; exit 1; }
if [[ "$DASHBOARD_URL" == http://* && "$ALLOW_INSECURE_HTTP" != true ]]; then
  echo 'Use HTTPS or explicitly --allow-insecure-http for trusted LAN HTTP.'; exit 1
fi
for tool in node npm git tar systemctl install useradd; do
  command -v "$tool" >/dev/null || { echo "Install prerequisite: $tool (see PRODUCTION.md)"; exit 1; }
done
NODE_BIN=$(command -v node)
NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
[[ "$NODE_MAJOR" -eq 24 ]] || { echo 'Install Node.js 24 LTS before running this installer.'; exit 1; }
SOURCE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
git -C "$SOURCE_DIR" rev-parse --verify "refs/tags/$VERSION^{commit}" >/dev/null
[[ $(git -C "$SOURCE_DIR" rev-parse HEAD) == $(git -C "$SOURCE_DIR" rev-parse "refs/tags/$VERSION^{commit}") ]] || { echo 'Check out the reviewed tag before installing.'; exit 1; }
[[ -z $(git -C "$SOURCE_DIR" status --porcelain) ]] || { echo 'Source checkout has changes; use a clean tagged checkout.'; exit 1; }
[[ -s "$API_KEY_FILE" ]] || { echo 'API key file is missing or empty.'; exit 1; }
KEY=$(cat -- "$API_KEY_FILE")
[[ "$KEY" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo 'Invalid API key characters.'; exit 1; }

STAGING=$(mktemp -d)
trap 'rm -rf -- "$STAGING"' EXIT
git -C "$SOURCE_DIR" archive "$VERSION" | tar -x -C "$STAGING"
(cd "$STAGING" && npm ci && npm run build && npm prune --omit=dev)
# Stop only after the new release builds successfully. Preserve configuration/data.
systemctl stop "$SERVICE_NAME" 2>/dev/null || true
id nexora-agent >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin nexora-agent
install -d -m 755 "$INSTALL_DIR"
cp -a "$STAGING/dist" "$STAGING/node_modules" "$STAGING/package.json" "$STAGING/package-lock.json" "$INSTALL_DIR/"
install -d -m 700 -o "$RUN_USER" "$CONFIG_DIR" "$STATE_DIR"
chown -R "$RUN_USER" "$STATE_DIR"
printf '%s\n' "$KEY" > "$CONFIG_DIR/agent-api-key"
chown "$RUN_USER" "$CONFIG_DIR/agent-api-key"
chmod 600 "$CONFIG_DIR/agent-api-key"
cat > "$CONFIG_DIR/agent.env" <<EOF
DASHBOARD_URL=$DASHBOARD_URL
API_KEY_FILE=$CONFIG_DIR/agent-api-key
ALLOW_INSECURE_HTTP=$ALLOW_INSECURE_HTTP
POLL_INTERVAL=10000
EVENT_CHECK_INTERVAL=5000
LOG_LEVEL=info
STATE_DIR=$STATE_DIR
EOF
chmod 600 "$CONFIG_DIR/agent.env"
cat > "/etc/systemd/system/$SERVICE_NAME.service" <<EOF
[Unit]
Description=Nexora Agent
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=10

[Service]
Type=simple
User=$RUN_USER
ExecStart=$NODE_BIN $INSTALL_DIR/dist/index.js
WorkingDirectory=$INSTALL_DIR
EnvironmentFile=$CONFIG_DIR/agent.env
Restart=on-failure
RestartSec=10
TimeoutStopSec=90
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=$STATE_DIR
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now "$SERVICE_NAME"
echo 'Nexora Agent installed. Verify: systemctl status homelab-agent; journalctl -u homelab-agent -n 50'
