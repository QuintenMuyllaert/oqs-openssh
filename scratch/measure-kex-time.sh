#!/bin/sh
# Handshake time per key exchange algorithm, measured against one fork sshd holding
# one host key. Each algorithm gets its own connection; the negotiated name is read
# out of ssh's own debug line, so the number is attributed to the algorithm ssh
# actually used, not the one we asked for.
#
# Usage: FORK=/nix/store/...-oqs-openssh-kex-all... ./measure-kex-time.sh kexlist.txt
#
# ssh exits 255 here: BatchMode with no user key means authentication fails. The KEX
# completes before that, and the negotiated name is read from ssh's debug line, so the
# time measured is the handshake. Auth failure is the expected exit, not a failure.
#
# PerSourcePenalties no is load-bearing. Each unauthenticated disconnect records a
# penalty against the source, and after a few sshd starts refusing with
# "kex_exchange_identification: banner line 0: Not allowed at this time". The first
# connection then measures a real handshake and every one after it measures a
# connection refused in ~15ms. Measured: 4 runs with the setting off gave
# 183/15/15/15 ms; with it on, 183/180/180/182 ms.
FORK=${FORK:?set FORK to the fork package}
LIST=${1:?kex list file}
W=$(mktemp -d)
$FORK/bin/ssh-keygen -q -t ssh-mldsa-87 -f $W/host -N ""

cat > $W/sshd_config <<EOF
Port 2222
HostKey $W/host
HostKeyAlgorithms ^ssh-mldsa-87
PidFile $W/pid
PerSourcePenalties no
EOF

$FORK/bin/sshd -D -f $W/sshd_config 2>$W/sshd.log &
SSHPID=$!
sleep 2

while read -r alg; do
  [ -n "$alg" ] || continue
  best=""
  negotiated=""
  for i in 1 2 3; do
    start=$(date +%s%N)
    $FORK/bin/ssh -F /dev/null -p 2222 \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=$W/kh \
      -o ConnectTimeout=10 -o BatchMode=yes \
      -o KexAlgorithms=$alg -o HostKeyAlgorithms=ssh-mldsa-87 \
      -o BatchMode=yes -v localhost true >/dev/null 2>$W/err </dev/null
    end=$(date +%s%N)
    ms=$(( (end - start) / 1000000 ))
    [ -z "$best" ] && best=$ms
    [ $ms -lt $best ] && best=$ms
    n=$(sed -n 's/.*kex: algorithm: //p' $W/err | head -1)
    [ -n "$n" ] && negotiated=$n
  done
  printf '%s\t%s\t%s\n' "$alg" "$negotiated" "$best"
done < $LIST

echo '=== sshd.log ===' >&2
cat $W/sshd.log >&2
echo '=== last ssh stderr ===' >&2
cat $W/err >&2

kill $SSHPID 2>/dev/null
sleep 0.5
