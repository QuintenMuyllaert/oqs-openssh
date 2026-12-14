#!/usr/bin/env bash
# Checks the composite pub overhead against the measured table.
#
# A composite public key blob is
#   string(algname) + string(classical fields) + string(pq_pubkey)
# where the classical fields are string(curve)+string(point) for an ECDSA
# composite and string(e)+string(n) for an RSA one. The overhead over the pure
# PQ key is therefore the algname delta plus each classical field with its
# 4-byte string length prefix.
#
# Point sizes are the EC group encoding: nistp256 65, nistp384 97, nistp521 133.
# RSA-3072 is e=3 (0x010001) + n=385. The algname delta is the length of
# "ecdsa-nistpNNN-" (15) or "rsa3072-" (8).
set -euo pipefail

awk -F'\t' '
  NR>1 { pub[$1]=$3 }
  END {
    n=split("ssh-ecdsa-nistp521-mldsa-87 ssh-ecdsa-nistp384-mldsa-65 ssh-ecdsa-nistp256-mldsa-44 ssh-ecdsa-nistp521-slhdsapuresha2256f ssh-ecdsa-nistp256-slhdsapuresha2128f ssh-ecdsa-nistp521-falcon1024 ssh-ecdsa-nistp256-falcon512 ssh-ecdsa-nistp521-mayo5 ssh-ecdsa-nistp384-mayo3 ssh-ecdsa-nistp256-mayo2 ssh-rsa3072-mldsa-44 ssh-rsa3072-slhdsapuresha2128f ssh-rsa3072-falcon512 ssh-rsa3072-mayo2", c, " ");
    split("ssh-mldsa-87 ssh-mldsa-65 ssh-mldsa-44 ssh-slhdsapuresha2256f ssh-slhdsapuresha2128f ssh-falcon1024 ssh-falcon512 ssh-mayo5 ssh-mayo3 ssh-mayo2 ssh-mldsa-44 ssh-slhdsapuresha2128f ssh-falcon512 ssh-mayo2", p, " ");
    split("15 15 15 15 15 15 15 15 15 15 8 8 8 8", delta, " ");
    split("133 97 65 133 65 133 65 133 97 65 385 385 385 385", pt, " ");
    split("8 8 8 8 8 8 8 8 8 8 3 3 3 3", curve, " ");
    bad = 0;
    for (i = 1; i <= n; i++) {
      pred = delta[i] + (4 + curve[i]) + (4 + pt[i]);
      meas = pub[c[i]] - pub[p[i]];
      if (pred != meas) {
        printf "MISMATCH %s  pred=%d measured=%d\n", c[i], pred, meas;
        bad++;
      }
    }
    printf "pub overhead: %d composites checked, %d mismatched\n", n, bad;
    exit bad;
  }
' scratch/sig-wire.tsv
