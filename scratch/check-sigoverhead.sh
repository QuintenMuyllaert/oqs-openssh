#!/usr/bin/env bash
# Checks the composite signature overhead against the measured table.
#
# ssh-oqs.c:353-367 builds a composite signature as
#   u32(len_classical) + classical + u32(len_pq) + pq
# where each half is string(algname) + string(sigbytes). The wire signature is
# string(algname) + string(that blob), so the overhead over the pure PQ key is
#
#   16 (the two u32 prefixes) + len(clsAlg) + clsSig
#
# clsAlg is the classical half's algorithm string. For an RSA composite that is
# "ssh-rsa" (7); for an ECDSA composite it is the composite wireName itself,
# because ssh_generic_sign signs with the composite key's own impl. clsSig is
# measured per composite: ECDSA is fixed-length per curve (72/105/139-ish), RSA
# is 384, Falcon is variable-length so the composite's Falcon signature is not
# the same byte count as the standalone Falcon key's.
set -euo pipefail

awk -F'\t' '
  NR>1 { sig[$1]=$4; clsSig[$1]=$7; pqs[$1]=$6 }
  END {
    n=split("ssh-ecdsa-nistp521-mldsa-87 ssh-ecdsa-nistp384-mldsa-65 ssh-ecdsa-nistp256-mldsa-44 ssh-ecdsa-nistp521-slhdsapuresha2256f ssh-ecdsa-nistp256-slhdsapuresha2128f ssh-ecdsa-nistp521-falcon1024 ssh-ecdsa-nistp256-falcon512 ssh-ecdsa-nistp521-mayo5 ssh-ecdsa-nistp384-mayo3 ssh-ecdsa-nistp256-mayo2 ssh-rsa3072-mldsa-44 ssh-rsa3072-slhdsapuresha2128f ssh-rsa3072-falcon512 ssh-rsa3072-mayo2", c, " ");
    split("ssh-mldsa-87 ssh-mldsa-65 ssh-mldsa-44 ssh-slhdsapuresha2256f ssh-slhdsapuresha2128f ssh-falcon1024 ssh-falcon512 ssh-mayo5 ssh-mayo3 ssh-mayo2 ssh-mldsa-44 ssh-slhdsapuresha2128f ssh-falcon512 ssh-mayo2", p, " ");
    # clsAlg length: the composite wireName for ECDSA, "ssh-rsa" for RSA
    split("27 27 27 37 37 29 28 24 24 24 7 7 7 7", alen, " ");
    bad = 0; drift = 0;
    for (i = 1; i <= n; i++) {
      cls = 16 + alen[i] + clsSig[c[i]];
      pqdrift = pqs[c[i]] - pqs[p[i]];
      meas = sig[c[i]] - sig[p[i]];
      if (cls + pqdrift != meas) {
        printf "MISMATCH %s  classical=%d pq_drift=%d measured=%d\n", c[i], cls, pqdrift, meas;
        bad++;
      }
      if (pqdrift != 0) {
        printf "pq_drift %s  %d bytes (Falcon signatures are variable-length)\n", c[i], pqdrift;
        drift++;
      }
    }
    printf "sig overhead: %d composites checked, %d classical-part mismatches, %d with PQ-side drift\n", n, bad, drift;
    exit bad;
  }
' scratch/sig-wire.tsv
