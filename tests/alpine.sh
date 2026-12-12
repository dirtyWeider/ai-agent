#!/bin/sh
set -eu
cd /src
bin=${1:-./ai-monitor-agent}
sh scripts/install.sh "$bin"
install -m 644 tests/fixtures/v01.toml /etc/ai-monitor/agent.toml
install -m 755 /old /usr/local/bin/v01
su -s /bin/sh ai-monitor -c 'v01 run & pid=$!; sleep 2; kill "$pid"; wait "$pid"'
id_before=$(cat /var/lib/ai-monitor/id)
sh scripts/install.sh "$bin"
cmp tests/fixtures/v01.toml /etc/ai-monitor/agent.toml
su -s /bin/sh ai-monitor -c 'ai-monitor-agent run & pid=$!; sleep 2; kill "$pid"; wait "$pid"'
test -s /var/lib/ai-monitor/state.v01
test "$id_before" = "$(cat /var/lib/ai-monitor/id)"
ai-monitor-agent doctor --json
ai-monitor-agent anomaly status
test "$(stat -c %U /var/lib/ai-monitor/state.json)" = ai-monitor
mkdir -p /tmp/smoke
cp -R scripts configs /tmp/smoke/
chmod -R a+rX /tmp/smoke
su -s /bin/sh ai-monitor -c 'cd /tmp/smoke && sh scripts/smoke.sh'
