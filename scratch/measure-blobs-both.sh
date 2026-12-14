#!/usr/bin/env bash
# One handshake, capturing blob dumps from BOTH sides.
#
# Usage: measure-blobs-both.sh <build-out-path> <kex-algorithm>
#
# Which side runs which function matters:
#   keypair  - client
#   enc      - server (the server builds the KEM ciphertext and the classical point)
#   dec      - client
#
# So a dump in _enc prints on the server's stderr, and a dump in _dec prints on
# the client's. sshd -D writes its stderr to the log file we redirect, so the
# server-side dumps land there.
set -u
B=$1
ALG=${2:-x25519-hqc-1-sha256@openquantumsafe.org}
W=$(mktemp -d)
PORT=${PORT:-2271}

$B/bin/ssh-keygen -q -t ssh-ed25519 -f "$W/hk" -N ""
printf 'Port %s\nHostKey %s/hk\nPidFile %s/pid\nStrictModes no\nPerSourcePenalties no\nLogLevel DEBUG3\n' "$PORT" "$W" "$W" > "$W/sshd_config"
PATH="$B/bin:$B/libexec:$PATH" $B/bin/sshd -f "$W/sshd_config" -D -e > "$W/server.log" 2>&1 &
SSHD_PID=$!
for _ in $(seq 1 50); do [ -f "$W/pid" ] && break; sleep 0.1; done

$B/bin/ssh -p $PORT -x -o BatchMode=yes -o StrictHostKeyChecking=no \
  -o KexAlgorithms="$ALG" -o PreferredAuthentications=none \
  -o UserKnownHostsFile="$W/kh" localhost true > "$W/client.log" 2>&1 < /dev/null
rc=$?

count_bytes() {
  # index(), not ~: the labels contain `(` and `+`, which awk would read as regex
  # metacharacters, and `$0 ~ "kem pub + ec point"` never matches the literal line.
  awk -v label="$1" '
    index($0, label) { inblock=1; next }
    inblock && /^[0-9a-f][0-9a-f]*: / {
      for (i = 1; i <= NF; i++) if ($i ~ /^[0-9a-f][0-9a-f]$/) total++
    }
    inblock && !/^[0-9a-f]+: / { inblock=0 }
    END { print total }
  ' "$2"
}

printf 'alg=%s exit=%s\n' "$ALG" "$rc"
for label in 'client blob (kem pub + x25519):' 'server blob (kem ct + x25519):' \
             'client blob (kem pub + ec point):' 'server blob (kem ct + ec point):' \
             'client public key:' 'server cipher text:'; do
  for side in client server; do
    n=$(count_bytes "$label" "$W/$side.log")
    [ -n "$n" ] && printf '  %s [%s] = %s\n' "$label" "$side" "$n"
  done
done
echo "workdir: $W"
kill "$SSHD_PID" 2>/dev/null
