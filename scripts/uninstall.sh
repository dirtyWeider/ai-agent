#!/bin/sh
set -eu
if [ -x /etc/init.d/ai-monitor-agent ]; then
    if rc-service ai-monitor-agent status >/dev/null 2>&1; then rc-service ai-monitor-agent stop; fi
    rc-update del ai-monitor-agent default || true
fi
rm -f /etc/init.d/ai-monitor-agent /usr/local/bin/ai-monitor-agent
