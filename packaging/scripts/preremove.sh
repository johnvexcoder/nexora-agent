#!/bin/sh
# Nexora Agent pre-remove. Upgrades keep the service running; removals stop it.
#   deb: "upgrade" on upgrade, "remove" on removal
#   rpm: 1 on upgrade, 0 on removal
#   apk / archlinux: called on removal only
case "$1" in
	upgrade|failed-upgrade|1) exit 0 ;;
esac
if [ -d /run/systemd/system ]; then
	systemctl disable --now nexora-agent.service >/dev/null 2>&1 || true
elif command -v rc-service >/dev/null 2>&1; then
	rc-service nexora-agent stop >/dev/null 2>&1 || true
	rc-update del nexora-agent >/dev/null 2>&1 || true
fi
exit 0
