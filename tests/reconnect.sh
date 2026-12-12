#!/bin/sh
set -eu
root=$PWD
bin=${BIN:-$root/target/x86_64-unknown-linux-musl/release/ai-monitor-agent}
dir=$(mktemp -d "$root/core-test.XXXXXX")
cd "$dir"
trap 'if [ -n "${server:-}" ]; then kill "$server" || true; fi; if [ -n "${agent:-}" ]; then kill "$agent" || true; fi; rm -rf "$dir"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=Mock -keyout ca.key -out ca.pem 2>/dev/null
openssl x509 -in ca.pem -outform DER -out ca.der
openssl req -newkey rsa:2048 -nodes -subj /CN=localhost -keyout key.pem -out server.csr 2>/dev/null
echo 'subjectAltName=IP:127.0.0.1' >ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile ext -out server.pem
echo fixture >token
chmod 600 token
sed -e 's/enabled = false/enabled = true/' -e 's/monitor.example.com/127.0.0.1:18443/' -e "s|/etc/ai-monitor/token|$dir/token|" -e "s|/var/lib/ai-monitor|$dir/state|" -e "/^\[core\]/a ca_der = \"$dir/ca.der\"" "$root/configs/agent.toml" >agent.toml
sed 's/disk.usage/memory.usage/;s/value = 95/value = 0/' "$root/configs/rules.toml" >rules.toml
export AI_MONITOR_CONFIG=$dir/agent.toml
"$bin" run & agent=$!
sleep 2
test "$(find state/queue -name '*.json' | wc -l)" -ge 2
node "$root/tests/mock-core.mjs" >requests & server=$!
sleep 10
cat requests
for route in register heartbeat metrics events; do grep -q "^$route " requests; done
test "$(find state/queue -name '*.json' | wc -l)" -eq 0
kill "$agent"
wait "$agent"
agent=
