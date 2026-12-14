#!/usr/bin/env bash
# Measures every host key type the fork can generate, from the built package.
#
# For each keygenType in lib/algorithms.nix:
#   - time ssh-keygen -q -t <type>
#   - decode the .pub blob and report its byte length (that is what goes on the wire
#     in the host key, and what ssh-keyscan prints)
#   - ssh-keygen -Y sign a file, decode the armored signature, report its byte length
#     (that is the signature the server sends during the handshake)
#
# Output: TSV on stdout. Nothing here is copied from a table.

set -u
F=/nix/store/1yxkjcypc6sapv875rlgwrw6aqqlwcih-oqs-openssh-10.4-2026-08_p1
KEYGEN=$F/bin/ssh-keygen
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# keygenType list, pulled out of the repo's own inventory.
grep -o 'keygenType = "[^"]*"' "$1" | sed 's/keygenType = "\(.*\)"/\1/' > "$WORK/types"

printf 'keygenType\tpub_bytes\tpriv_bytes\tsig_bytes\tkeygen_ms\n'

while read -r type; do
  [ -n "$type" ] || continue
  k="$WORK/k"
  t0=$(date +%s%N)
  if ! $KEYGEN -q -t "$type" -f "$k" -N "" 2>"$WORK/err"; then
    printf '%s\tFAIL\tFAIL\tFAIL\tFAIL\n' "$type"
    continue
  fi
  t1=$(date +%s%N)
  ms=$(( (t1 - t0) / 1000000 ))

  # The .pub line is "<algo> <base64> <comment>". The base64 is the wire blob.
  pub=$(awk '{print $2}' "$k.pub")
  publen=$(printf '%s' "$pub" | base64 -d | wc -c)
  privlen=$(wc -c < "$k")

  # -Y sign writes <file>.sig, armored. Strip the armor, decode, count.
  echo "probe payload" > "$WORK/payload"
  if ! $KEYGEN -Y sign -f "$k" -n test "$WORK/payload" >"$WORK/sign.err" 2>&1; then
    printf '%s\t%s\t%s\tFAIL\t%s\n' "$type" "$publen" "$privlen" "$ms"
    continue
  fi
  siglen=$(sed -n '/-----BEGIN SSH SIGNATURE-----/,/-----END SSH SIGNATURE-----/p' \
            "$WORK/payload.sig" | grep -v '^-----' | tr -d '\n' | base64 -d | wc -c)

  printf '%s\t%s\t%s\t%s\t%s\n' "$type" "$publen" "$privlen" "$siglen" "$ms"
  rm -f "$k" "$k.pub" "$WORK/payload.sig"
done < "$WORK/types"
