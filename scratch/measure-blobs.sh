#!/usr/bin/env bash
# One handshake against a debug build, capturing the KEX blob dumps.
#
# Usage: measure-blobs.sh <build-out-path> <kex-algorithm>
#
# The builds this is meant for are built with -DDEBUG_KEXECDH (scratch/hqc-debug.nix,
# scratch/debug-kexecdh.nix). That gate is compile time: the normal package has the
# dump statements compiled out, so `ssh -o LogLevel=DEBUG3` can never print a blob.
#
# Labels the dumps print, by module:
#   kexmlkem768x25519.c  "client public key mlkem768:", "server public key 25519:",
#                        "server cipher text:", "encoded shared secret:"
#   kexoqs.c (patched)   "client public key:", "server cipher text:"
#   kexoqsecdh.c (patched) "client blob (kem pub + ec point):",
#                          "server blob (kem ct + ec point):"
set -u
B=$1
ALG=${2:-hqc-5-sha512}
W=$(mktemp -d)
PORT=${PORT:-2265}

$B/bin/ssh-keygen -q -t ssh-ed25519 -f "$W/hk" -N ""
printf 'Port %s\nHostKey %s/hk\nPidFile %s/pid\nStrictModes no\nPerSourcePenalties no\n' "$PORT" "$W" "$W" > "$W/sshd_config"
PATH="$B/bin:$B/libexec:$PATH" $B/bin/sshd -f "$W/sshd_config" -D > "$W/server.log" 2>&1 &
SSHD_PID=$!
for _ in $(seq 1 50); do [ -f "$W/pid" ] && break; sleep 0.1; done

$B/bin/ssh -p $PORT -x -o BatchMode=yes -o StrictHostKeyChecking=no \
  -o KexAlgorithms="$ALG" -o PreferredAuthentications=none \
  -o UserKnownHostsFile="$W/kh" localhost true > "$W/client.log" 2>&1 < /dev/null
rc=$?

# sshbuf_dump_data (sshbuf-misc.c:38) prints "%.4zu: " then 16 "%02x " fields,
# a space, then the ascii tail, one line per 16 bytes. Counting the two-hex-digit
# fields counts the bytes. mawk has no interval regex, so the pattern is written out.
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
  ' "$W/client.log"
}

# exit 255 is expected: PreferredAuthentications=none ends the session with
# "Permission denied" after the KEX has completed. The KEX is what is measured.
printf 'alg=%s exit=%s\n' "$ALG" "$rc"
for label in 'client public key mlkem768:' 'client public key c25519:' \
             'client public key:' 'client blob (kem pub + ec point):' \
             'client blob (kem pub + x25519):' \
             'server public key 25519:' 'server cipher text:' \
             'server blob (kem ct + ec point):' 'server blob (kem ct + x25519):' \
             'encoded shared secret:'; do
  n=$(count_bytes "$label")
  [ -n "$n" ] && printf '  %s = %s\n' "$label" "$n"
done
echo "workdir: $W"
kill "$SSHD_PID" 2>/dev/null
