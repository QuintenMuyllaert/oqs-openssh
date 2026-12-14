#!/usr/bin/env bash
# The ADR 0003 blocker, measured live against a fork sshd configured the way this
# module configures it, using the ssh_config files the module actually generates.
#
# Four cases:
#   1. stock ssh reading the default (fork-only) ssh_config  -> exit 255 at parse
#   2. stock ssh reading the stock-compatible ssh_config     -> connects
#   3. fork ssh reading the stock-compatible ssh_config      -> connects, PQ first
#   4. fork ssh reading the default ssh_config               -> connects, PQ first
#
# The Include line is stripped from both files: it points at a systemd drop-in by
# absolute store path, and ssh checks the owner of every file it reads.
set -u
F=/nix/store/1yxkjcypc6sapv875rlgwrw6aqqlwcih-oqs-openssh-10.4-2026-08_p1
S=/nix/store/r8ifq0dl070z8namhk6mirxschy9lc8a-openssh-10.6p2
DEFAULT=$1
STOCK=$2
W=$(mktemp -d)
PORT=2283

# The module's host keys, in inventory order, plus ed25519 and RSA.
awk -F'"' '/keygenType = /{t=$2} /pathName = /{p=$2} /wireName = /{print t"\t"p"\t"$2}' \
  lib/algorithms.nix > "$W/pairs"
while IFS=$'\t' read -r type path wire; do
  [ -n "$type" ] || continue
  $F/bin/ssh-keygen -q -t "$type" -f "$W/ssh_host_${path}_key" -N ""
done < "$W/pairs"
$F/bin/ssh-keygen -q -t ed25519 -f "$W/ssh_host_ed25519_key" -N ""
$F/bin/ssh-keygen -q -t rsa -b 4096 -f "$W/ssh_host_rsa_key" -N ""

sigline="^$(awk -F'"' '/wireName = /{printf "%s,", $2}' lib/algorithms.nix | sed 's/,$//')"
kexline="^$( { awk '/kexPostQuantum = \[/,/\];/' lib/algorithms.nix; awk '/kexClassic = \[/,/\];/' lib/algorithms.nix; } \
  | awk -F'"' '/^    "/{printf "%s,", $2}' | sed 's/,$//')"

{
  printf 'Port %s\n' "$PORT"
  while IFS=$'\t' read -r type path wire; do
    [ -n "$type" ] || continue
    printf 'HostKey %s/ssh_host_%s_key\n' "$W" "$path"
  done < "$W/pairs"
  printf 'HostKey %s/ssh_host_ed25519_key\nHostKey %s/ssh_host_rsa_key\n' "$W" "$W"
  printf 'HostKeyAlgorithms %s\nKexAlgorithms %s\n' "$sigline" "$kexline"
  printf 'PidFile %s/pid\nStrictModes no\nPerSourcePenalties no\n' "$W"
} > "$W/sshd_config"

PATH="$F/bin:$F/libexec:$PATH" $F/bin/sshd -f "$W/sshd_config" -D > "$W/server.log" 2>&1 &
SSHD_PID=$!
for _ in $(seq 1 60); do [ -f "$W/pid" ] && break; sleep 0.1; done

strip() { grep -v '^Include ' "$1" > "$2"; }
strip "$DEFAULT" "$W/default_ssh_config"
strip "$STOCK" "$W/stock_ssh_config"

printf 'client\tconfig\texit\tkex\thost_key\n'

run() {
  local bin=$1 cfg=$2 label=$3
  local out rc kex hk
  out=$($bin -F "$cfg" -p $PORT -x -v -o BatchMode=yes -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile="$W/kh" -o PreferredAuthentications=none \
        localhost true 2>&1 < /dev/null)
  rc=$?
  kex=$(printf '%s' "$out" | tr -d '\r' | sed -n 's/.*kex: algorithm: \([^ ]*\).*/\1/p' | head -1)
  hk=$(printf '%s' "$out" | tr -d '\r' | sed -n 's/.*kex: host key algorithm: \([^ ]*\).*/\1/p' | head -1)
  printf '%s\t%s\t%s\t%s\t%s\n' "$label" "$(basename "$cfg")" "$rc" "${kex:-none}" "${hk:-none}"
}

run "$S" "$W/default_ssh_config" "stock+default"
run "$S" "$W/stock_ssh_config" "stock+stockCompatible"
run "$F" "$W/stock_ssh_config" "fork+stockCompatible"
run "$F" "$W/default_ssh_config" "fork+default"

kill "$SSHD_PID" 2>/dev/null
rm -rf "$W"
