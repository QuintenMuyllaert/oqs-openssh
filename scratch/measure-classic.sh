#!/usr/bin/env bash
# Handshake cost for the classic host keys the module also generates, measured the
# same way as the post-quantum ones: one sshd per key, three runs, median.
set -u
F=/nix/store/1yxkjcypc6sapv875rlgwrw6aqqlwcih-oqs-openssh-10.4-2026-08_p1
SSH=$F/bin/ssh
W=$(mktemp -d)
PORT=2256
SSHD_PID=""
cleanup() { kill "$SSHD_PID" 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT

printf 'keygenType\twireName\tpub_bytes\tsig_bytes\tkeygen_ms\thandshake_ms\n'

# type, wire name, ssh-keygen args
while read -r type wire args; do
  [ -n "$type" ] || continue
  kill "$SSHD_PID" 2>/dev/null; sleep 0.2
  t0=$(date +%s%N)
  $F/bin/ssh-keygen -q -t "$type" $args -f "$W/hk" -N "" || { echo "$type FAIL"; continue; }
  t1=$(date +%s%N)
  keyms=$(( (t1 - t0) / 1000000 ))
  pub=$(awk '{print $2}' "$W/hk.pub")
  publen=$(printf '%s' "$pub" | base64 -d | wc -c)
  echo probe > "$W/payload"
  $F/bin/ssh-keygen -Y sign -f "$W/hk" -n test "$W/payload" >/dev/null 2>&1
  siglen=$(sed -n '/BEGIN SSH SIGNATURE/,/END SSH SIGNATURE/p' "$W/payload.sig" | grep -v '^-----' | tr -d '\n' | base64 -d | wc -c)

  printf 'Port %s\nHostKey %s/hk\nHostKeyAlgorithms ^%s\nKexAlgorithms mlkem768x25519-sha256\nPidFile %s/pid\nStrictModes no\nMaxStartups 10:30:200\nPerSourcePenalties no\n' \
    "$PORT" "$W" "$wire" "$W" > "$W/sshd_config"
  PATH="$F/bin:$F/libexec:$PATH" $F/bin/sshd -f "$W/sshd_config" -D > "$W/log" 2>&1 &
  SSHD_PID=$!
  for _ in $(seq 1 50); do [ -f "$W/pid" ] && break; sleep 0.1; done
  # the pid file appears before the listener is bound; settle before timing
  sleep 0.5

  times=()
  for _ in 1 2 3; do
    s=$(date +%s%N)
    $SSH -p $PORT -x -v -o BatchMode=yes -o StrictHostKeyChecking=no \
      -o PreferredAuthentications=none -o UserKnownHostsFile="$W/kh" \
      localhost true >/dev/null 2>&1 < /dev/null
    e=$(date +%s%N)
    times+=( $(( (e - s) / 1000000 )) )
  done
  med=$(printf '%s\n' "${times[@]}" | sort -n | sed -n '2p')
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$type" "$wire" "$publen" "$siglen" "$keyms" "$med"
  rm -f "$W/hk" "$W/hk.pub" "$W/payload.sig"
done
