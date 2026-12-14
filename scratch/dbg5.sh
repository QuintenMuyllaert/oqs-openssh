#!/usr/bin/env bash
set -u
F=/nix/store/1yxkjcypc6sapv875rlgwrw6aqqlwcih-oqs-openssh-10.4-2026-08_p1
SSHD=$F/bin/sshd
SSH=$F/bin/ssh
W=/home/quinten/Documents/git/repos/oqs-openssh/scratch/dbgW
PORT=2250
SSHD_PID=""

start() {
  "$F/bin/ssh-keygen" -q -t ssh-ed25519 -f "$W/hk" -N ""
  printf 'Port %s\nHostKey %s/hk\nPidFile %s/pid\nStrictModes no
LogLevel DEBUG1\n' "$PORT" "$W" "$W" > "$W/sshd_config"
  PATH="$F/bin:$F/libexec:$PATH" $SSHD -f "$W/sshd_config" -D > "$W/log" 2>&1 &
  SSHD_PID=$!
  for _ in $(seq 1 50); do [ -f "$W/pid" ] && break; sleep 0.1; done
}
trap "kill $SSHD_PID 2>/dev/null" EXIT EXIT

mkdir -p "$W"
start

while read -r kex; do
  [ -n "$kex" ] || continue
  n=0
  for i in 1 2 3; do
    s=$(date +%s%N)
    "$SSH" -p $PORT -x -v -o BatchMode=yes -o StrictHostKeyChecking=no \
      -o KexAlgorithms="$kex" -o PreferredAuthentications=none \
      -o UserKnownHostsFile="$W/kh" localhost true > "$W/raw$i" 2>&1 < /dev/null
    rc=$?
    e=$(date +%s%N)
    echo "$(( (e - s) / 1000000 ))ms rc=$rc" >> "$W/times"
    n=$((n+1))
  done
  ps -p "$SSHD_PID" >/dev/null 2>&1 && alive=yes || alive=DEAD
  alg=$(tr -d '\r' < "$W/raw2" | sed -n 's/.*kex: algorithm: \([^ ]*\).*/\1/p' | head -1)
  echo "ROW $kex listener=$alive alg=${alg:-NONE} times=$(cat "$W/times")"
  echo "  raw2 tail: $(tr -d '\r' < "$W/raw2" | tail -1)"
  echo "  server log tail: $(tail -1 "$W/log")"
  : > "$W/times"
done < "$1"
