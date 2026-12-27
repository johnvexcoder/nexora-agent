#!/bin/sh
# Nexora Agent pre-remove. Upgrades keep the service running; removals stop it.
#   deb: "upgrade" on upgrade, "remove" on removal
#   rpm: 1 on upgrade, 0 on removal
#   apk / archlinux: called on removal only
case "$1" in
	upgrade|failed-upgrade|1) exit 0 ;;
esac
if [ -d /run/systemd/system ]; then
	systemctl disable --now nexora-agent-operator.service nexora-agent.service >/dev/null 2>&1 || true
elif command -v rc-service >/dev/null 2>&1; then
	for s in nexora-agent-operator nexora-agent; do
		rc-service "$s" stop >/dev/null 2>&1 || true
		rc-update del "$s" >/dev/null 2>&1 || true
	done
fi
exit 0
