#!/usr/bin/env bash
# Handshake cost per host key type, measured against a real sshd on localhost.
#
# For each keygenType: keygen it, start the fork's sshd with exactly that one host
# key, connect with the fork's ssh, read the negotiated KEX and host key names out
# of ssh -v, time the connection. Three runs, median.
#
# Runs unprivileged: sshd on port 2242, config and keys under a temp dir.
# Output: TSV on stdout.

set -u
F=/nix/store/1yxkjcypc6sapv875rlgwrw6aqqlwcih-oqs-openssh-10.4-2026-08_p1
SSHD=$F/bin/sshd
SSH=$F/bin/ssh
W=$(mktemp -d)
PORT=2242
SSHD_PID=""

cleanup() { kill "$SSHD_PID" 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT

# keygenType -> wireName, from the repo's inventory
awk -F'"' '/keygenType = /{t=$2} /wireName = /{print t"\t"$2}' "$1" > "$W/pairs"

printf 'keygenType\twireName\tpub_bytes\tsig_bytes\tkeygen_ms\tnegotiated_kex\tnegotiated_hostkey\thandshake_ms\n'

while IFS=$'\t' read -r type wire; do
  [ -n "$type" ] || continue
  kill "$SSHD_PID" 2>/dev/null
  sleep 0.2

  t0=$(date +%s%N)
  "$F/bin/ssh-keygen" -q -t "$type" -f "$W/hk" -N "" || { printf '%s\tFAIL\n' "$type"; continue; }
  t1=$(date +%s%N)
  keyms=$(( (t1 - t0) / 1000000 ))

  pub=$(awk '{print $2}' "$W/hk.pub")
  publen=$(printf '%s' "$pub" | base64 -d | wc -c)

  # sshd's own HostKeyAlgorithms default has no post-quantum names, so the server
  # has to be told to offer this one; ^ puts it at the head of its defaults.
  printf 'Port %s\nHostKey %s/hk\nHostKeyAlgorithms ^%s\nKexAlgorithms mlkem768x25519-sha256\nPidFile %s/pid\nStrictModes no\nMaxStartups 10:30:200\nPerSourcePenalties no\n' \
    "$PORT" "$W" "$wire" "$W" > "$W/sshd_config"
  PATH="$F/bin:$F/libexec:$PATH" $SSHD -f "$W/sshd_config" -D &
  SSHD_PID=$!
  for _ in $(seq 1 50); do [ -f "$W/pid" ] && break; sleep 0.1; done
  # the pid file appears before the listener is bound; settle before timing
  sleep 0.5

  alg=""; hk=""; times=()
  for _ in 1 2 3; do
    s=$(date +%s%N)
    out=$("$SSH" -p $PORT -x -v -o BatchMode=yes -o StrictHostKeyChecking=no \
          -o PreferredAuthentications=none -o UserKnownHostsFile="$W/kh" \
          localhost true 2>&1 < /dev/null)
    e=$(date +%s%N)
    times+=( $(( (e - s) / 1000000 )) )
    alg=$(printf '%s' "$out" | sed -n 's/.*kex: algorithm: \([^ ]*\).*/\1/p' | head -1)
    hk=$(printf '%s' "$out" | sed -n 's/.*kex: host key algorithm: \([^ ]*\).*/\1/p' | head -1)
  done
  med=$(printf '%s\n' "${times[@]}" | sort -n | sed -n '2p')

  # signature the server sent: ssh-keygen -Y sign with the same key
  echo probe > "$W/payload"
  "$F/bin/ssh-keygen" -Y sign -f "$W/hk" -n test "$W/payload" >/dev/null 2>&1
  siglen=$(sed -n '/BEGIN SSH SIGNATURE/,/END SSH SIGNATURE/p' "$W/payload.sig" \
            | grep -v '^-----' | tr -d '\n' | base64 -d | wc -c)

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$type" "$wire" "$publen" "$siglen" "$keyms" "$alg" "$hk" "$med"
  rm -f "$W/hk" "$W/hk.pub" "$W/payload.sig"
done < "$W/pairs"
