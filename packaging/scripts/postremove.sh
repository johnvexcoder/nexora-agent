#!/bin/sh
# Nexora Agent post-remove. Configuration and state are kept unless purged
# (deb "purge"), so reinstalling restores the same node identity.
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
fi
if [ "$1" = "purge" ]; then
	rm -rf /var/lib/nexora-agent /var/lib/nexora-agent-operator
	rm -f /etc/nexora-agent/agent-api-key /etc/nexora-agent/operator.json /etc/nexora-agent/operator-key.pem /etc/nexora-agent/enrollment.json
fi
exit 0
