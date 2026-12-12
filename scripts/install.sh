#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
bin=${1:-./ai-monitor-agent}
test -x "$bin"
id ai-monitor >/dev/null 2>&1 || adduser -S -D -H -s /sbin/nologin ai-monitor
grep -q '^ai-monitor:' /etc/group || addgroup -S ai-monitor
addgroup ai-monitor ai-monitor
mkdir -p /usr/local/bin /etc/ai-monitor/plugins /etc/init.d /etc/conf.d /var/lib/ai-monitor /usr/local/lib/ai-monitor/plugins
chown ai-monitor:ai-monitor /var/lib/ai-monitor
chmod 700 /var/lib/ai-monitor
install -m 755 "$bin" /usr/local/bin/ai-monitor-agent.new
mv /usr/local/bin/ai-monitor-agent.new /usr/local/bin/ai-monitor-agent
for file in agent.toml rules.toml; do
    test -e "/etc/ai-monitor/$file" || install -m 644 "configs/$file" "/etc/ai-monitor/$file"
done
test -e /etc/conf.d/ai-monitor-agent || install -m 644 packaging/openrc/ai-monitor-agent.conf /etc/conf.d/ai-monitor-agent
install -m 755 packaging/openrc/ai-monitor-agent /etc/init.d/ai-monitor-agent
