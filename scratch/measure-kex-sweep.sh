#!/usr/bin/env bash
# Sweep every KEX the kex-all build adds, one per run, against one sshd.
#
# The server has one host key (ssh-mldsa-87, the module's first), so the host key
# is fixed and the key exchange is the only variable. Each row records the name the
# server negotiated and the median of 3 handshakes.
#
# The server is checked after every row; if it died it is restarted and the row is
# marked, so the table does not report a dead server as a fast handshake.
#
# PerSourcePenalties no is load-bearing: sshd records a penalty per unauthenticated
# disconnect and starts refusing with "Not allowed at this time", which measures a
# refused connection in ~15 ms instead of a handshake.
#
# Usage: ./measure-kex-sweep.sh scratch/kex-new-names.txt > scratch/kex-sweep.tsv

set -u
F=${FORK:-/nix/store/pqpygrwja2x74dqgwssy42jid7si1xqw-oqs-openssh-kex-all-10.4-2026-08_p1}
SSHD=$F/bin/sshd
SSH=$F/bin/ssh
W=$(mktemp -d)
PORT=2247
SSHD_PID=""

start() {
  # ed25519, not a post-quantum key: the client's default HostKeyAlgorithms list has
  # no ssh-mldsa-87, so a PQ host key gives "kex: host key algorithm: (no match)" and
  # the row reports a match failure that is not the variable under test.
  "$F/bin/ssh-keygen" -q -t ssh-ed25519 -f "$W/hk" -N ""
  printf 'Port %s\nHostKey %s/hk\nPidFile %s/pid\nStrictModes no\nMaxStartups 10:30:200\nPerSourcePenalties no\n' "$PORT" "$W" "$W" > "$W/sshd_config"
  PATH="$F/bin:$F/libexec:$PATH" $SSHD -f "$W/sshd_config" -D > "$W/log" 2>&1 &
  SSHD_PID=$!
  for _ in $(seq 1 50); do [ -f "$W/pid" ] && break; sleep 0.1; done
}

cleanup() { kill "$SSHD_PID" 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT

start

printf 'kex_name\tnegotiated\tmedian_ms\thost_key\n'

while read -r kex; do
  [ -n "$kex" ] || continue
  restarted=""
  if ! kill -0 "$SSHD_PID" 2>/dev/null; then
    start
    restarted=restarted
  fi
  times=(); alg=""; key=""
  for _ in 1 2 3; do
    s=$(date +%s%N)
    # stdin from /dev/null: ssh inherits the loop's stdin, which is the file being
    # read, and eats the remaining algorithm names.
    out=$("$SSH" -p $PORT -x -v -o BatchMode=yes -o StrictHostKeyChecking=no \
          -o KexAlgorithms="$kex" -o PreferredAuthentications=none \
          -o UserKnownHostsFile="$W/kh" localhost true 2>&1 < /dev/null)
    e=$(date +%s%N)
    times+=( $(( (e - s) / 1000000 )) )
    alg=$(printf '%s' "$out" | tr -d '\r' | sed -n 's/.*kex: algorithm: \([^ ]*\).*/\1/p' | head -1)
    key=$(printf '%s' "$out" | tr -d '\r' | sed -n 's/.*kex: host key algorithm: \(.*\)/\1/p' | head -1)
  done
  med=$(printf '%s\n' "${times[@]}" | sort -n | sed -n '2p')
  printf '%s\t%s\t%s\t%s%s\n' "$kex" "${alg:-none}" "$med" "${key:-none}" "$restarted"
done < "$1"
