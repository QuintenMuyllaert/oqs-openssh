#!/usr/bin/env bash
# KEX sweep: one server (ed25519 host key), one algorithm per run, so the key
# exchange is the only variable. Times the connection, reads the negotiated name.
#
# The server is checked after every row; if it died, it is restarted and the row
# is marked so the table does not silently report failures as timings.

set -u
F=/nix/store/9hd3cnlw8wyqvfgygpzd3z16acwdc5a8-oqs-openssh-hqc-10.4-2026-08_p1
SSHD=$F/bin/sshd
SSH=$F/bin/ssh
W=$(mktemp -d)
PORT=2247
SSHD_PID=""

start() {
  "$F/bin/ssh-keygen" -q -t ssh-ed25519 -f "$W/hk" -N ""
  printf 'Port %s\nHostKey %s/hk\nPidFile %s/pid\nStrictModes no\nMaxStartups 10:30:200\nPerSourcePenalties no\n' "$PORT" "$W" "$W" > "$W/sshd_config"
  PATH="$F/bin:$F/libexec:$PATH" $SSHD -f "$W/sshd_config" -D > "$W/log" 2>&1 &
  SSHD_PID=$!
  for _ in $(seq 1 50); do [ -f "$W/pid" ] && break; sleep 0.1; done
}

cleanup() { kill "$SSHD_PID" 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT

start

printf 'kex_name\tnegotiated\thandshake_ms\n'

while read -r kex; do
  [ -n "$kex" ] || continue
  if ! kill -0 "$SSHD_PID" 2>/dev/null; then
    start
    echo "server restarted before $kex" >&2
  fi
  times=(); alg=""
  for _ in 1 2 3; do
    s=$(date +%s%N)
    # stdin from /dev/null: ssh inherits the loop's stdin, which is the file
    # being read, and eats the remaining algorithm names.
    out=$("$SSH" -p $PORT -x -v -o BatchMode=yes -o StrictHostKeyChecking=no \
          -o KexAlgorithms="$kex" -o PreferredAuthentications=none \
          -o UserKnownHostsFile="$W/kh" localhost true 2>&1 < /dev/null)
    e=$(date +%s%N)
    times+=( $(( (e - s) / 1000000 )) )
    alg=$(printf '%s' "$out" | tr -d '\r' | sed -n 's/.*kex: algorithm: \([^ ]*\).*/\1/p' | head -1)
  done
  med=$(printf '%s\n' "${times[@]}" | sort -n | sed -n '2p')
  printf '%s\t%s\t%s\n' "$kex" "${alg:-none}" "$med"
done < "$1"
