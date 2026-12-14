#!/usr/bin/env bash
# Rebuild kex-map.tsv from the fork binary's own `ssh -Q kex` output, so the map
# can never claim a scheme the build does not have. The old map carried 7 HQC rows
# and 3 mldsa signature rows that the binary rejects.
set -euo pipefail

FORK=/nix/store/1yxkjcypc6sapv875rlgwrw6aqqlwcih-oqs-openssh-10.4-2026-08_p1
OUT=scratch/kex-map.tsv

# family + liboqs scheme id, keyed on the wire name. Classic KEX have no liboqs side.
map() {
  case "$1" in
    curve25519-sha256|curve25519-sha256@libssh.org) echo "classic	-	-" ;;
    diffie-hellman-*)                              echo "classic	-	-" ;;
    ecdh-sha2-nistp*)                              echo "classic	-	-" ;;
    mlkem512-sha256)                               echo "ML-KEM	ml_kem_512	1" ;;
    mlkem768-sha256|mlkem768nistp256-sha256|mlkem768x25519-sha256) echo "ML-KEM	ml_kem_768	3" ;;
    mlkem1024-sha384|mlkem1024nistp384-sha384)     echo "ML-KEM	ml_kem_1024	5" ;;
    ecdh-nistp256-ml-kem-512*)                     echo "ML-KEM	ml_kem_512	1" ;;
    x25519-ml-kem-512*)                            echo "ML-KEM	ml_kem_512	1" ;;
    kyber-512-sha256|ecdh-nistp256-kyber-512*|x25519-kyber-512*) echo "Kyber	kyber_512	1" ;;
    kyber-768-sha384|ecdh-nistp384-kyber-768*)     echo "Kyber	kyber_768	3" ;;
    kyber-1024-sha512|ecdh-nistp521-kyber-1024*)   echo "Kyber	kyber_1024	5" ;;
    bike-l1-sha512|ecdh-nistp256-bike-l1*|x25519-bike-l1*) echo "BIKE	bike_l1	1" ;;
    bike-l3-sha512|ecdh-nistp384-bike-l3*)         echo "BIKE	bike_l3	3" ;;
    bike-l5-sha512|ecdh-nistp521-bike-l5*)         echo "BIKE	bike_l5	5" ;;
    frodokem-640-aes-sha256|ecdh-nistp256-frodokem-640-aes*|x25519-frodokem-640-aes*) echo "FrodoKEM	frodokem_640_aes	1" ;;
    frodokem-976-aes-sha384|ecdh-nistp384-frodokem-976-aes*) echo "FrodoKEM	frodokem_976_aes	3" ;;
    frodokem-1344-aes-sha512|ecdh-nistp521-frodokem-1344-aes*) echo "FrodoKEM	frodokem_1344_aes	5" ;;
    frodokem-640-shake-sha256|ecdh-nistp256-frodokem-640-shake*|x25519-frodokem-640-shake*) echo "FrodoKEM	frodokem_640_shake	1" ;;
    frodokem-976-shake-sha384|ecdh-nistp384-frodokem-976-shake*) echo "FrodoKEM	frodokem_976_shake	3" ;;
    frodokem-1344-shake-sha512|ecdh-nistp521-frodokem-1344-shake*) echo "FrodoKEM	frodokem_1344_shake	5" ;;
    sntrup761-sha512|sntrup761x25519-sha512|sntrup761x25519-sha512@openssh.com) echo "NTRU-Prime	ntruprime_sntrup761	2" ;;
    *) echo "UNMAPPED	-	-" ;;
  esac
}

: > "$OUT"
printf 'wire_name	family	liboqs_scheme	nist_level\n' >> "$OUT"
unmapped=0
while read -r name; do
  row=$(map "$name")
  printf '%s	%s\n' "$name" "$row" >> "$OUT"
  [[ $row == UNMAPPED* ]] && unmapped=$((unmapped + 1))
done < <("$FORK/bin/ssh" -Q kex | sort)

echo "rows: $(($(wc -l < "$OUT") - 1))"
echo "unmapped: $unmapped"
echo "families: $(tail -n +2 "$OUT" | cut -f2 | sort | uniq -c | sort -rn | tr '\n' ';')"
