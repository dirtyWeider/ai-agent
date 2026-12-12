#!/bin/sh
set -eu
bin=${BIN:-./ai-monitor-agent}
seconds=${1:-60}
tmp=$(mktemp -d)
export AI_MONITOR_CONFIG=$tmp/agent.toml
src=$(dirname "$0")/../configs
sed -e "s|/var/lib/ai-monitor|$tmp/db|" -e 's|/etc/ai-monitor/plugins|/nonexistent|' -e '/^\[logging\]/a paths = []' "$src/agent.toml" >"$tmp/agent.toml"
cp "$src/rules.toml" "$tmp/"
"$bin" run >"$tmp/out" &
pid=$!
cleanup() {
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
sleep "$seconds"
grep -E 'VmRSS|VmHWM|Threads' "/proc/$pid/status"
awk -v hz="$(getconf CLK_TCK)" -v duration="$seconds" '{printf "CPU %.3f%%\n",100*($14+$15)/hz/duration}' "/proc/$pid/stat"
wc -c "$tmp/db/state.json" "$bin"
