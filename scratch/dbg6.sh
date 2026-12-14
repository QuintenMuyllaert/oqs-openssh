#!/usr/bin/env bash
set -u
F=/nix/store/1yxkjcypc6sapv875rlgwrw6aqqlwcih-oqs-openssh-10.4-2026-08_p1
W=$(mktemp -d); PORT=2251
"$F/bin/ssh-keygen" -q -t ssh-mldsa-87 -f "$W/hk" -N ""
printf 'Port %s\nHostKey %s/hk\nPidFile %s/pid\nStrictModes no\nLogLevel DEBUG3\nPerSourcePenalties no\nMaxStartups 10:30:200\n' "$PORT" "$W" "$W" > "$W/sshd_config"
PATH="$F/bin:$F/libexec:$PATH" $F/bin/sshd -f "$W/sshd_config" -D > "$W/log" 2>&1 &
PID=$!
for _ in $(seq 1 50); do [ -f "$W/pid" ] && break; sleep 0.1; done
trap 'kill $PID 2>/dev/null; rm -rf "$W"' EXIT
$F/bin/ssh -p $PORT -o LogLevel=DEBUG3 -x -o BatchMode=yes -o StrictHostKeyChecking=no \
  -o KexAlgorithms=mlkem1024nistp384-sha384 -o PreferredAuthentications=none \
  -o UserKnownHostsFile="$W/kh" localhost true > "$W/raw" 2>&1 < /dev/null
echo "=== client: kex lines ==="
grep -iE 'kex|blob|mlkem' "$W/raw" | head -20
echo "=== client: any debug3 lines ==="
grep -c 'debug3' "$W/raw"
echo "=== server log: kex lines ==="
grep -iE 'kex:|blob' "$W/log" | head -10
