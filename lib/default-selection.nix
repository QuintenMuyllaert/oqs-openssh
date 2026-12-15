# The algorithm selection this repo ships with, as data.
#
# One list decides four things that used to be kept in sync by hand:
#
#   - the generate.yml the fork's oqs-template/generate.py turns into C
#   - which composite host keys exist at all (ssh-rsa3072-falcon1024 or not)
#   - the HostKeyAlgorithms / KexAlgorithms lines in sshd_config and ssh_config
#   - which host keys sshd is asked to generate
#
# Order matters and is the decision, not a detail. OpenSSH negotiates the first
# algorithm the *client* proposed that the server also offers (kex.c:choose_hostkeyalg,
# match.c:match_list), so a server controls membership and a client controls order —
# and this module writes both sides, so this list is what actually gets used.
#
# NIST category descending, and inside a category:
#   signatures: standardised before candidate (FIPS 204, then FIPS 205, then the FN-DSA
#     candidate, then the MAYO round), then the pure key before its composites
#   key exchange: hybrid before pure, because a hybrid still holds if either half breaks
# See docs/adr/0005-security-category-priority-order.md.
#
# Names are the liboqs macros from lib/inventory.nix, not wire names: `ml_dsa_87`, not
# `ssh-mldsa-87`. A name that is not in the inventory fails at eval.
#
# Levels and `standard` strings below are what liboqs 0.16.0 reports, read out of the
# probe in scratch/all16-probed.tsv and carried into lib/inventory.nix:
#
#     OQS_SIG_new("ML-DSA-87") -> claimed_nist_level 5, alg_version "FIPS204"
#     OQS_SIG_new("MAYO-5")    -> claimed_nist_level 5, alg_version "round2"
#     OQS_KEM_new("ML-KEM-768") -> claimed_nist_level 3, alg_version "FIPS203"
#     OQS_KEM_new("sntrup761")  -> claimed_nist_level 2
#
# Key-type budget: each signature costs 1 key type and each composite partner 1 more,
# against the 26-key-type ceiling in ssh-keyscan.c. This selection is 10 signatures +
# 14 composites = 24, which is what the shipped build uses. There are 2 slots of
# headroom; lib/selection.nix refuses a selection over the ceiling at eval time.
# See docs/adr/0006-key-type-mask-caps-algorithm-count.md.
{
  kex = [
    # ---- NIST security category 5 ----
    # ML-KEM (FIPS 203) first: standardised, and mlkem768nistp384-sha384 is the only
    # category-5 key exchange in the whole set. It heads the list and stock OpenSSH
    # 10.6p2 does not know it, which is safe: a stock client proposes its own list and
    # the server matches the first name both have, so stock lands on
    # mlkem768x25519-sha256. Measured — stock 10.6p2 has no category-5 KEX at all, so a
    # stock peer caps the session at category 3 whatever this list leads with.
    "ml_kem_1024"
    # FrodoKEM second: not chosen by NIST, but unstructured-lattice and AES-only, so it
    # is the one here that survives a structured-lattice break. Its keys are enormous
    # (19584 bytes public at 1344) and it is the slowest of the five, which is the price.
    "frodokem_1344_aes"
    "frodokem_1344_shake"
    # BIKE (error-coding). Category 5, 1541-byte keys, and fast: 32 ms keygen at L1 per
    # the probe. Not a lattice, so a second opinion on ML-KEM and FrodoKEM both.
    "bike_l5"
    # Kyber last of the five: superseded by ML-KEM, which is a standardised rounding of
    # the same construction. It is here for peers that only speak the older
    # `@openquantumsafe.org` / `@amazon.com` names, not because it is preferred.
    "kyber_1024"

    # ---- NIST security category 3 ----
    # ML-KEM-768: the category this whole repo is actually reachable at with a stock
    # peer, because mlkem768x25519-sha256 and mlkem768nistp256-sha256 are upstream
    # OpenSSH names. Its x25519 hybrid is not generated from generate.yml at all — it is
    # hardcoded in the fork's myproposal.h and compiled in by USE_MLKEM768X25519.
    "ml_kem_768"
    "frodokem_976_aes"
    "frodokem_976_shake"
    "bike_l3"
    "kyber_768"

    # ---- NIST security category 2 ----
    # NTRU Prime first: 32-byte keys, the smallest key exchange here, and the only one
    # of these with an upstream hybrid (sntrup761x25519-sha512) that stock OpenSSH also
    # speaks. Both spellings are in stock 10.6p2's own list; the fork implements both.
    "ntruprime_sntrup761"

    # ---- NIST security category 1 ----
    # Category 1 is 128-bit security, which is where a post-quantum scheme lands when it
    # is sized to beat a Grover-speedup of a 256-bit key rather than to match AES-256.
    # Kept because a peer that only offers these still connects, and because these are
    # the smallest and fastest of the set.
    "ml_kem_512"
    "frodokem_640_aes"
    "frodokem_640_shake"
    "bike_l1"
    "kyber_512"
  ];

  sig = [
    # ---- NIST security category 5 ----
    # ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium). Standardised, lattice-based, and
    # the scheme the rest of this list is measured against: 1312-byte public key, 2420-
    # byte signature at level 87, and the fastest of the category-5 signatures to verify.
    "ml_dsa_87"
    # SLH-DSA (FIPS 205, formerly SPHINCS+). Stateless hash-based: 32-byte public key at
    # 128 bits, 64 at 256, and a 49856-byte signature at 256f. Second opinion on the
    # whole list — if a structured-lattice break lands, this is the one that survives.
    "slh_dsa_pure_sha2_256f"
    # Falcon. Fast to verify, slowest of these to keygen (24 ms for falcon1024 per the
    # probe), and the tightest keys here: 666-byte public, 1280-byte signature. liboqs
    # carries it as "20211101 with PQClean patches": selected by NIST as FN-DSA and the
    # basis of FIPS 206, but not yet a published FIPS the way ML-DSA and SLH-DSA are.
    # Its implementation is floating-point, which is its own portability problem.
    "falcon_1024"
    # MAYO (MQ + UOV). Public key 5554 bytes at mayo5 per liboqs, 5571 on the wire.
    # Still a candidate: NIST IR 8610 (2026-05-14) advanced it to round 3 of the
    # additional-signatures competition, and the 2025 wedge attack cost MAYO2 about 30
    # bits. Lowest maturity of the four category-5 schemes here, so it is last of them.
    "mayo_5"

    # ---- NIST security category 3 ----
    "ml_dsa_65"
    "mayo_3"

    # ---- NIST security category 2 ----
    # ML-DSA-44 sits at category 2 by liboqs' own claimed_nist_level, even though the
    # fork's generate.yml labels it level 1 for its own RSA-hybrid bookkeeping.
    # lib/selection.nix carries both numbers (level and nistLevel) and uses each for its
    # own job: the build level drives the ssh-rsa.c strcmp chain, the NIST level drives
    # the proposal order.
    "ml_dsa_44"

    # ---- NIST security category 1 ----
    # The last enabled signature here must have an rsa3072 partner, because
    # oqs-template/ssh-rsa.c/list_l1_rsa_hybrids.fragment emits the closing paren of its
    # strcmp chain only on the last RSA hybrid of the last level-1 signature. mayo_2 has
    # one; drop it and ssh-rsa.c fails to compile with "expected expression before
    # 'return'". lib/selection.nix checks this at eval time and names the signature.
    "slh_dsa_pure_sha2_128f"
    "falcon_512"
    "mayo_2"
  ];
}
