#!/bin/sh
set -eu
bin=${BIN:-ai-monitor-agent}
tmp=$(mktemp -d)
pid=
cleanup() {
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
export AI_MONITOR_CONFIG=$tmp/agent.toml
src=$(dirname "$0")/../configs
sed -e "s|/var/lib/ai-monitor|$tmp/db|" -e "/^\[logging\]/a paths = [\"$tmp/messages\"]" -e 's|/etc/ai-monitor/plugins|/nonexistent|' "$src/agent.toml" >"$tmp/agent.toml"
cp "$src/rules.toml" "$tmp/"
echo 'kernel: Out of memory: Killed process 123 (fixture)' >"$tmp/messages"
"$bin" --help
"$bin" run >"$tmp/out" &
pid=$!
sleep 6
"$bin" health --json
"$bin" events --severity critical --json | grep kernel_oom
"$bin" incidents --json | grep memory_pressure
"$bin" learning pause
"$bin" learning resume
kill "$pid"
wait "$pid"
pid=
