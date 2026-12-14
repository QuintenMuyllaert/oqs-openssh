#!/usr/bin/env bash
# Same as measure-blobs-both.sh, but sshd's stderr goes through a pipe, not a
# regular file.
#
# Why: ssh_sandbox_child (sandbox-rlimit.c) sets RLIMIT_FSIZE = 0 in the privsep
# child. RLIMIT_FSIZE applies to writes to regular files. When sshd's stderr is a
# regular file, the child inherits that fd and the first write past offset 0 raises
# SIGXFSZ (signal 25), killing the session child mid-KEX. With stderr as a pipe the
# limit does not apply, the child survives, and the server-side dump is readable.
set -u
B=$1
ALG=${2:-x25519-hqc-1-sha256@openquantumsafe.org}
W=$(mktemp -d)
PORT=${PORT:-2279}

$B/bin/ssh-keygen -q -t ssh-ed25519 -f "$W/hk" -N ""
printf 'Port %s\nHostKey %s/hk\nPidFile %s/pid\nStrictModes no\nPerSourcePenalties no\nLogLevel DEBUG3\n' "$PORT" "$W" "$W" > "$W/sshd_config"

# cat reads the pipe and writes the file; sshd's stderr is never a regular file.
PATH="$B/bin:$B/libexec:$PATH" $B/bin/sshd -f "$W/sshd_config" -D 2>&1 | cat > "$W/server.log" &
SSHD_PID=$!
for _ in $(seq 1 50); do [ -f "$W/pid" ] && break; sleep 0.1; done

$B/bin/ssh -p $PORT -x -o BatchMode=yes -o StrictHostKeyChecking=no \
  -o KexAlgorithms="$ALG" -o PreferredAuthentications=none \
  -o UserKnownHostsFile="$W/kh" localhost true > "$W/client.log" 2>&1 < /dev/null
rc=$?

count_bytes() {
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
