#!/usr/bin/env bash
set -u
F=/nix/store/1yxkjcypc6sapv875rlgwrw6aqqlwcih-oqs-openssh-10.4-2026-08_p1
SSHD=$F/bin/sshd
SSH=$F/bin/ssh
W=$(mktemp -d)
PORT=2249
SSHD_PID=""

start() {
  "$F/bin/ssh-keygen" -q -t ssh-ed25519 -f "$W/hk" -N ""
  printf 'Port %s\nHostKey %s/hk\nPidFile %s/pid\nStrictModes no\n' "$PORT" "$W" "$W" > "$W/sshd_config"
  PATH="$F/bin:$F/libexec:$PATH" $SSHD -f "$W/sshd_config" -D > "$W/log" 2>&1 &
  SSHD_PID=$!
  for _ in $(seq 1 50); do [ -f "$W/pid" ] && break; sleep 0.1; done
}
trap 'kill "$SSHD_PID" 2>/dev/null; rm -rf "$W"' EXIT

start

while read -r kex; do
  [ -n "$kex" ] || continue
  "$SSH" -p $PORT -x -v -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o KexAlgorithms="$kex" -o PreferredAuthentications=none \
    -o UserKnownHostsFile="$W/kh" localhost true > "$W/raw" 2>&1
  rc=$?
  alg=$(tr -d '\r' < "$W/raw" | sed -n 's/.*kex: algorithm: \([^ ]*\).*/\1/p' | head -1)
  echo "== $kex rc=$rc alg=${alg:-none}"
  tr -d '\r' < "$W/raw" | grep -E 'kex: algorithm|no match|Unable to negotiate|Permission denied' | head -2
done < "$1"
