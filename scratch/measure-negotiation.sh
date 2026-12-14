#!/usr/bin/env bash
# A fork sshd configured the way this module configures it: every host key the
# inventory lists plus ed25519 and RSA-4096, HostKeyAlgorithms and KexAlgorithms
# written with `^` and the inventory's order. Then connected to by the fork's ssh
# (which reads the module's ssh_config order) and by stock OpenSSH 10.6p2's ssh
# (which reads its own defaults). The negotiated pair is measured, not reasoned out.

set -u
F=/nix/store/1yxkjcypc6sapv875rlgwrw6aqqlwcih-oqs-openssh-10.4-2026-08_p1
S=/nix/store/r8ifq0dl070z8namhk6mirxschy9lc8a-openssh-10.6p2
W=$(mktemp -d)
PORT=2254
INV="$1"

# keygenType + pathName + wireName per entry, in inventory order
awk -F'"' '/keygenType = /{t=$2} /pathName = /{p=$2} /wireName = /{print t"\t"p"\t"$2}' "$INV" > "$W/pairs"

while IFS=$'\t' read -r type path wire; do
  [ -n "$type" ] || continue
  $F/bin/ssh-keygen -q -t "$type" -f "$W/ssh_host_${path}_key" -N ""
done < "$W/pairs"
$F/bin/ssh-keygen -q -t ed25519 -f "$W/ssh_host_ed25519_key" -N ""
$F/bin/ssh-keygen -q -t rsa -b 4096 -f "$W/ssh_host_rsa_key" -N ""

# the module's `^` lists
sigline="^$(awk -F'"' '/wireName = /{printf "%s,", $2}' "$INV" | sed 's/,$//')"
kexline="^$( { awk '/kexPostQuantum = \[/,/\];/' "$INV"; awk '/kexClassic = \[/,/\];/' "$INV"; } | awk -F'"' '/^    "/{printf "%s,", $2}' | sed 's/,$//')"

{
  printf 'Port %s\n' "$PORT"
  while IFS=$'\t' read -r type path wire; do
    [ -n "$type" ] || continue
    printf 'HostKey %s/ssh_host_%s_key\n' "$W" "$path"
  done < "$W/pairs"
  printf 'HostKey %s/ssh_host_ed25519_key\nHostKey %s/ssh_host_rsa_key\n' "$W" "$W"
  printf 'HostKeyAlgorithms %s\n' "$sigline"
  printf 'KexAlgorithms %s\n' "$kexline"
  printf 'PidFile %s/pid\nStrictModes no\nMaxStartups 10:30:200\nPerSourcePenalties no\n' "$W"
} > "$W/sshd_config"

PATH="$F/bin:$F/libexec:$PATH" $F/bin/sshd -f "$W/sshd_config" -D > "$W/log" 2>&1 &
SSHD_PID=$!
for _ in $(seq 1 60); do [ -f "$W/pid" ] && break; sleep 0.1; done

printf 'client\tkex\thost_key\n'

# 1. the fork's client, with the module's client order
forkclient=$( { awk '/kexPostQuantum = \[/,/\];/' "$INV"; awk '/kexClassic = \[/,/\];/' "$INV"; } | awk -F'"' '/^    "/{printf "%s,", $2}' | sed 's/,$//')
forkclient_sig=$(awk -F'"' '/wireName = /{printf "%s,", $2}' "$INV" | sed 's/,$//')
out=$($F/bin/ssh -p $PORT -x -v -o BatchMode=yes -o StrictHostKeyChecking=no \
      -o KexAlgorithms="$forkclient" -o HostKeyAlgorithms="$forkclient_sig" \
      -o UserKnownHostsFile="$W/kh" -o PreferredAuthentications=none \
      localhost true 2>&1 < /dev/null)
printf 'fork\t%s\t%s\n' \
  "$(printf '%s' "$out" | tr -d '\r' | sed -n 's/.*kex: algorithm: \([^ ]*\).*/\1/p' | head -1)" \
  "$(printf '%s' "$out" | tr -d '\r' | sed -n 's/.*kex: host key algorithm: \([^ ]*\).*/\1/p' | head -1)"

# 2. stock 10.6p2, its own defaults. -F /dev/null: on this host /etc/ssh/ssh_config
# is the fork-only file stock ssh refuses to parse (docs/adr/0003), so stock ssh has
# to be pointed at an empty config to get as far as a handshake at all.
out=$($S/bin/ssh -F /dev/null -p $PORT -x -v -o BatchMode=yes -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile="$W/kh" -o PreferredAuthentications=none \
      localhost true 2>&1 < /dev/null)
printf 'stock\t%s\t%s\n' \
  "$(printf '%s' "$out" | tr -d '\r' | sed -n 's/.*kex: algorithm: \([^ ]*\).*/\1/p' | head -1)" \
  "$(printf '%s' "$out" | tr -d '\r' | sed -n 's/.*kex: host key algorithm: \([^ ]*\).*/\1/p' | head -1)"

# 3. stock 10.6p2 told to prefer the composite name it knows
out=$($S/bin/ssh -F /dev/null -p $PORT -x -v -o BatchMode=yes -o StrictHostKeyChecking=no \
      -o HostKeyAlgorithms=ssh-mldsa44-ed25519,ssh-ed25519 \
      -o UserKnownHostsFile="$W/kh" -o PreferredAuthentications=none \
      localhost true 2>&1 < /dev/null)
printf 'stock+composite\t%s\t%s\n' \
  "$(printf '%s' "$out" | tr -d '\r' | sed -n 's/.*kex: algorithm: \([^ ]*\).*/\1/p' | head -1)" \
  "$(printf '%s' "$out" | tr -d '\r' | sed -n 's/.*kex: host key algorithm: \([^ ]*\).*/\1/p' | head -1)"

# 4. stock 10.6p2 reading the live /etc/ssh/ssh_config on this host: it dies at
# parse time, before any handshake. This is the ADR 0003 measurement.
out=$($S/bin/ssh -p $PORT -x -v -o BatchMode=yes -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile="$W/kh" -o PreferredAuthentications=none \
      localhost true 2>&1 < /dev/null)
rc=$?
printf 'stock+system_config\texit=%s\t%s\n' "$rc" \
  "$(printf '%s' "$out" | tr -d '\r' | grep -E 'Bad key types|Unsupported KEX|terminating' | head -1 | cut -c1-60)"

kill "$SSHD_PID" 2>/dev/null
rm -rf "$W"
