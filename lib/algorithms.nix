# The algorithm inventory for the OQS OpenSSH fork, as one source of truth.
#
# Every name here was checked against the built package, not copied from a README:
#
#   ssh -Q kex            -> 51 key exchange algorithms
#   ssh-keygen -t <type>  -> 25 post-quantum signature key types
#
# Two names matter and they are not always the same:
#
#   keygenType  what you pass to `ssh-keygen -t` (used by services.openssh.hostKeys)
#   wireName    what goes in HostKeyAlgorithms / PubkeyAcceptedAlgorithms
#
# For 24 of the 25 they differ only by the `ssh-` prefix, and the prefixed form works
# for both. The exception is the upstream composite: `ssh-keygen -t mldsa44-ed25519`
# works but `ssh-keygen -t ssh-mldsa44-ed25519` fails, and its wire name is
# `ssh-mldsa44-ed25519@openssh.com`. Getting this backwards is the usual reason a
# post-quantum host key silently never gets generated.
#
# Verified with the fork at rev 4c308eff (OpenSSH 10.4p1 + OQS 2026-08):
#   ssh-keygen -q -t ssh-mldsa44-ed25519 -f k -N ""  -> unknown key type
#   ssh-keygen -q -t mldsa44-ed25519     -f k -N ""  -> ssh-mldsa44-ed25519@openssh.com
{ }:

let
  # Post-quantum signature keys the fork can generate and serve as host keys.
  # `bits` is only set where ssh-keygen needs it; none of these take a size.
  #
  # The list is in proposal order: NIST security category descending, then how far the
  # scheme has got through standardisation, then pure before composite. See
  # docs/adr/0005-security-category-priority-order.md.
  #
  # `level` is `claimed_nist_level` read out of the liboqs the fork links against
  # (0.15.0), not a number copied from a table:
  #
  #     OQS_SIG_new("ML-DSA-87")->claimed_nist_level == 5, alg_version "FIPS204"
  #     OQS_SIG_new("MAYO-5")   ->claimed_nist_level == 5, alg_version "round2"
  #
  # For a composite the level is the post-quantum part's level. The classical half adds
  # nothing against the adversary this ordering is built for: a CRQC breaks Ed25519,
  # P-256 and RSA-3072, so `ssh-ecdsa-nistp256-mldsa-44` is a level-2 key that also
  # needs P-256 to still work. `ssh-oqs.c:ssh_generic_verify` confirms both halves must
  # verify, so a composite is never stronger than its post-quantum part and is one
  # assumption weaker to rely on than the pure key beside it.
  signatureKeys = [
    # ---- NIST security category 5 ----
    # ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium). Standardised, lattice-based, and
    # the scheme the rest of this list is measured against.
    {
      keygenType = "ssh-mldsa-87";
      wireName = "ssh-mldsa-87";
      pathName = "mldsa_87";
      family = "ML-DSA-87";
      level = 5;
      standard = "FIPS 204";
    }

    # SLH-DSA (FIPS 205, formerly SPHINCS+). Stateless hash-based: 32-byte public key at
    # 128 bits, 64 at 256, and a 49856-byte signature at 256f. Second opinion on the
    # whole list — if a structured-lattice break lands, this is the one that survives.
    {
      keygenType = "ssh-slhdsapuresha2256f";
      wireName = "ssh-slhdsapuresha2256f";
      pathName = "slhdsapuresha2256f";
      family = "SLH-DSA-SHA2-256f";
      level = 5;
      standard = "FIPS 205";
    }

    # Falcon. Fast to verify, slowest of these to keygen (24 ms for falcon1024). liboqs
    # carries it as "20211101 with PQClean patches": selected by NIST as FN-DSA and the
    # basis of FIPS 206, but not yet a published FIPS the way ML-DSA and SLH-DSA are.
    {
      keygenType = "ssh-falcon1024";
      wireName = "ssh-falcon1024";
      pathName = "falcon1024";
      family = "Falcon-1024";
      level = 5;
      standard = "FN-DSA (FIPS 206 candidate)";
    }

    # MAYO (MQ + UOV). Public key 5554 bytes at mayo5 per liboqs, 5571 on the wire.
    # Still a candidate: NIST IR 8610 (2026-05-14) advanced it to round 3 of the
    # additional-signatures competition, and the 2025 wedge attack cost MAYO2 about 30
    # bits. Lowest maturity of the four category-5 schemes here, so it is last of them.
    {
      keygenType = "ssh-mayo5";
      wireName = "ssh-mayo5";
      pathName = "mayo5";
      family = "MAYO-5";
      level = 5;
      standard = "NIST round 3 candidate";
    }

    # Composite signatures: a classic key plus a post-quantum key, both verified. These
    # come after the pure key of the same category because they add a classical
    # dependency without adding post-quantum strength. Their only real job is a peer
    # that can only check ECDSA or RSA — and that peer needs this fork anyway to check
    # the post-quantum half, so on this system they are backup, not the head of the list.
    {
      keygenType = "ssh-ecdsa-nistp521-mldsa-87";
      wireName = "ssh-ecdsa-nistp521-mldsa-87";
      pathName = "ecdsa_nistp521_mldsa_87";
      family = "ECDSA P-521 + ML-DSA-87";
      level = 5;
      standard = "FIPS 204";
    }
    {
      keygenType = "ssh-ecdsa-nistp521-slhdsapuresha2256f";
      wireName = "ssh-ecdsa-nistp521-slhdsapuresha2256f";
      pathName = "ecdsa_nistp521_slhdsapuresha2256f";
      family = "ECDSA P-521 + SLH-DSA-SHA2-256f";
      level = 5;
      standard = "FIPS 205";
    }
    {
      keygenType = "ssh-ecdsa-nistp521-falcon1024";
      wireName = "ssh-ecdsa-nistp521-falcon1024";
      pathName = "ecdsa_nistp521_falcon1024";
      family = "ECDSA P-521 + Falcon-1024";
      level = 5;
      standard = "FN-DSA (FIPS 206 candidate)";
    }
    {
      keygenType = "ssh-ecdsa-nistp521-mayo5";
      wireName = "ssh-ecdsa-nistp521-mayo5";
      pathName = "ecdsa_nistp521_mayo5";
      family = "ECDSA P-521 + MAYO-5";
      level = 5;
      standard = "NIST round 3 candidate";
    }

    # ---- NIST security category 3 ----
    {
      keygenType = "ssh-mldsa-65";
      wireName = "ssh-mldsa-65";
      pathName = "mldsa_65";
      family = "ML-DSA-65";
      level = 3;
      standard = "FIPS 204";
    }
    {
      keygenType = "ssh-mayo3";
      wireName = "ssh-mayo3";
      pathName = "mayo3";
      family = "MAYO-3";
      level = 3;
      standard = "NIST round 3 candidate";
    }
    {
      keygenType = "ssh-ecdsa-nistp384-mldsa-65";
      wireName = "ssh-ecdsa-nistp384-mldsa-65";
      pathName = "ecdsa_nistp384_mldsa_65";
      family = "ECDSA P-384 + ML-DSA-65";
      level = 3;
      standard = "FIPS 204";
    }
    {
      keygenType = "ssh-ecdsa-nistp384-mayo3";
      wireName = "ssh-ecdsa-nistp384-mayo3";
      pathName = "ecdsa_nistp384_mayo3";
      family = "ECDSA P-384 + MAYO-3";
      level = 3;
      standard = "NIST round 3 candidate";
    }

    # ---- NIST security category 2 ----
    {
      keygenType = "ssh-mldsa-44";
      wireName = "ssh-mldsa-44";
      pathName = "mldsa_44";
      family = "ML-DSA-44";
      level = 2;
      standard = "FIPS 204";
    }

    # Upstream OpenSSH composite (draft-miller-sshm-00): ML-DSA-44 and Ed25519 in one
    # key. It used to be first here because it is the one type NixOS already lists in
    # services.openssh.hostKeys by default. It is a category-2 key, so under a
    # security-first order it sits with the other category-2 keys.
    #
    # Stock OpenSSH 10.6p2 has a name for this scheme, `ssh-mldsa44-ed25519`, but the
    # fork writes `ssh-mldsa44-ed25519@openssh.com` and neither build accepts the
    # other's name, so moving it down costs nothing for stock interop: a stock client
    # falls through to ssh-ed25519 either way. Measured.
    {
      keygenType = "mldsa44-ed25519";
      wireName = "ssh-mldsa44-ed25519@openssh.com";
      pathName = "mldsa44_ed25519";
      family = "ML-DSA-44 + Ed25519";
      level = 2;
      standard = "FIPS 204";
      note = "the only post-quantum host key stock OpenSSH 10.6 has a name for, under a name the fork will not parse";
    }
    {
      keygenType = "ssh-ecdsa-nistp256-mldsa-44";
      wireName = "ssh-ecdsa-nistp256-mldsa-44";
      pathName = "ecdsa_nistp256_mldsa_44";
      family = "ECDSA P-256 + ML-DSA-44";
      level = 2;
      standard = "FIPS 204";
    }
    {
      keygenType = "ssh-rsa3072-mldsa-44";
      wireName = "ssh-rsa3072-mldsa-44";
      pathName = "rsa3072_mldsa_44";
      family = "RSA-3072 + ML-DSA-44";
      level = 2;
      standard = "FIPS 204";
    }

    # ---- NIST security category 1 ----
    {
      keygenType = "ssh-slhdsapuresha2128f";
      wireName = "ssh-slhdsapuresha2128f";
      pathName = "slhdsapuresha2128f";
      family = "SLH-DSA-SHA2-128f";
      level = 1;
      standard = "FIPS 205";
    }
    {
      keygenType = "ssh-falcon512";
      wireName = "ssh-falcon512";
      pathName = "falcon512";
      family = "Falcon-512";
      level = 1;
      standard = "FN-DSA (FIPS 206 candidate)";
    }
    {
      keygenType = "ssh-mayo2";
      wireName = "ssh-mayo2";
      pathName = "mayo2";
      family = "MAYO-2";
      level = 1;
      standard = "NIST round 3 candidate";
    }
    {
      keygenType = "ssh-ecdsa-nistp256-slhdsapuresha2128f";
      wireName = "ssh-ecdsa-nistp256-slhdsapuresha2128f";
      pathName = "ecdsa_nistp256_slhdsapuresha2128f";
      family = "ECDSA P-256 + SLH-DSA-SHA2-128f";
      level = 1;
      standard = "FIPS 205";
    }
    {
      keygenType = "ssh-rsa3072-slhdsapuresha2128f";
      wireName = "ssh-rsa3072-slhdsapuresha2128f";
      pathName = "rsa3072_slhdsapuresha2128f";
      family = "RSA-3072 + SLH-DSA-SHA2-128f";
      level = 1;
      standard = "FIPS 205";
    }
    {
      keygenType = "ssh-ecdsa-nistp256-falcon512";
      wireName = "ssh-ecdsa-nistp256-falcon512";
      pathName = "ecdsa_nistp256_falcon512";
      family = "ECDSA P-256 + Falcon-512";
      level = 1;
      standard = "FN-DSA (FIPS 206 candidate)";
    }
    {
      keygenType = "ssh-rsa3072-falcon512";
      wireName = "ssh-rsa3072-falcon512";
      pathName = "rsa3072_falcon512";
      family = "RSA-3072 + Falcon-512";
      level = 1;
      standard = "FN-DSA (FIPS 206 candidate)";
    }
    {
      keygenType = "ssh-ecdsa-nistp256-mayo2";
      wireName = "ssh-ecdsa-nistp256-mayo2";
      pathName = "ecdsa_nistp256_mayo2";
      family = "ECDSA P-256 + MAYO-2";
      level = 1;
      standard = "NIST round 3 candidate";
    }
    {
      keygenType = "ssh-rsa3072-mayo2";
      wireName = "ssh-rsa3072-mayo2";
      pathName = "rsa3072_mayo2";
      family = "RSA-3072 + MAYO-2";
      level = 1;
      standard = "NIST round 3 candidate";
    }
  ];

  # NIST security category of each key exchange, from the same liboqs:
  #
  #     OQS_KEM_new("ML-KEM-768") ->claimed_nist_level == 3, alg_version "FIPS203"
  #     OQS_KEM_new("ML-KEM-1024")->claimed_nist_level == 5, alg_version "FIPS203"
  #     OQS_KEM_new("sntrup761")  ->claimed_nist_level == 2
  #     OQS_KEM_new("BIKE-L5")    ->claimed_nist_level == 5, alg_version "Additional - 01/07/2023"
  #
  # An entry here for a name that is not in kexPostQuantum is harmless; a name in
  # kexPostQuantum with no entry here fails `checks.priority-order`.
  kexLevel = {
    "mlkem768x25519-sha256" = 3;
    "mlkem768nistp256-sha256" = 3;
    "mlkem1024nistp384-sha384" = 5;
    "mlkem768-sha256" = 3;
    "mlkem1024-sha384" = 5;
    "mlkem512-sha256" = 1;
    "x25519-ml-kem-512-sha256@openquantumsafe.org" = 1;
    "ecdh-nistp256-ml-kem-512-sha256@openquantumsafe.org" = 1;

    "x25519-frodokem-640-aesr2-sha256@openquantumsafe.org" = 1;
    "x25519-frodokem-640-shaker2-sha256@openquantumsafe.org" = 1;
    "ecdh-nistp256-frodokem-640-aesr2-sha256@openquantumsafe.org" = 1;
    "ecdh-nistp384-frodokem-976-aesr2-sha384@openquantumsafe.org" = 3;
    "ecdh-nistp521-frodokem-1344-aesr2-sha512@openquantumsafe.org" = 5;
    "ecdh-nistp256-frodokem-640-shaker2-sha256@openquantumsafe.org" = 1;
    "ecdh-nistp384-frodokem-976-shaker2-sha384@openquantumsafe.org" = 3;
    "ecdh-nistp521-frodokem-1344-shaker2-sha512@openquantumsafe.org" = 5;
    "frodokem-640-aes-sha256" = 1;
    "frodokem-976-aes-sha384" = 3;
    "frodokem-1344-aes-sha512" = 5;
    "frodokem-640-shake-sha256" = 1;
    "frodokem-976-shake-sha384" = 3;
    "frodokem-1344-shake-sha512" = 5;

    "sntrup761x25519-sha512@openssh.com" = 2;
    "sntrup761x25519-sha512" = 2;
    "sntrup761-sha512" = 2;

    "x25519-bike-l1r4-sha512@openquantumsafe.org" = 1;
    "ecdh-nistp256-bike-l1r4-sha512@openquantumsafe.org" = 1;
    "ecdh-nistp384-bike-l3r4-sha512@openquantumsafe.org" = 3;
    "ecdh-nistp521-bike-l5r4-sha512@openquantumsafe.org" = 5;
    "bike-l1-sha512" = 1;
    "bike-l3-sha512" = 3;
    "bike-l5-sha512" = 5;

    "x25519-kyber-512r3-sha256-d00@amazon.com" = 1;
    "ecdh-nistp256-kyber-512r3-sha256-d00@openquantumsafe.org" = 1;
    "ecdh-nistp384-kyber-768r3-sha384-d00@openquantumsafe.org" = 3;
    "ecdh-nistp521-kyber-1024r3-sha512-d00@openquantumsafe.org" = 5;
    "kyber-512-sha256" = 1;
    "kyber-768-sha384" = 3;
    "kyber-1024-sha512" = 5;
  };

  # Key exchange, in the order a server should propose them: category descending, and
  # inside a category a hybrid (post-quantum plus a classical exchange) before a pure
  # post-quantum one, because a hybrid still holds if either half breaks.
  #
  # Grouped by how much you can trust the primitive, not by key size:
  #   1. ML-KEM (FIPS 203) hybrids. mlkem768x25519-sha256 and mlkem768nistp256-sha256
  #      are also in upstream OpenSSH 10.6, so a stock peer negotiates them too.
  #   2. FrodoKEM. Not chosen by NIST, but unstructured-lattice and AES-only, so it is
  #      the conservative choice if a lattice break ever lands.
  #   3. sntrup761 (NTRU-style). Upstream ships sntrup761x25519-sha512@openssh.com.
  #   4. BIKE and Kyber. Kyber was superseded by ML-KEM; it is here for peers that
  #      only speak the older names, not because it is preferred.
  #   5. Classic, so a peer with no OQS build still connects.
  #
  # mlkem1024nistp384-sha384 is at the head and stock OpenSSH 10.6p2 does not know it.
  # That is safe: a stock client proposes its own list, the fork's server matches the
  # first name both sides have, and stock lands on mlkem768x25519-sha256. Measured
  # against a server whose KexAlgorithms leads with mlkem1024nistp384-sha384:
  #
  #     fork client  -> mlkem1024nistp384-sha384   (category 5)
  #     stock client -> mlkem768x25519-sha256       (category 3)
  #
  # Stock 10.6p2 has no category-5 KEX at all, so a stock peer caps the session at
  # category 3 whatever this list leads with.
  kexPostQuantum = [
    # category 5
    "mlkem1024nistp384-sha384"
    "mlkem1024-sha384"
    "ecdh-nistp521-frodokem-1344-aesr2-sha512@openquantumsafe.org"
    "ecdh-nistp521-frodokem-1344-shaker2-sha512@openquantumsafe.org"
    "frodokem-1344-aes-sha512"
    "frodokem-1344-shake-sha512"
    "ecdh-nistp521-bike-l5r4-sha512@openquantumsafe.org"
    "bike-l5-sha512"
    "ecdh-nistp521-kyber-1024r3-sha512-d00@openquantumsafe.org"
    "kyber-1024-sha512"

    # category 3
    "mlkem768x25519-sha256"
    "mlkem768nistp256-sha256"
    "mlkem768-sha256"
    "ecdh-nistp384-frodokem-976-aesr2-sha384@openquantumsafe.org"
    "ecdh-nistp384-frodokem-976-shaker2-sha384@openquantumsafe.org"
    "frodokem-976-aes-sha384"
    "frodokem-976-shake-sha384"
    "ecdh-nistp384-bike-l3r4-sha512@openquantumsafe.org"
    "bike-l3-sha512"
    "ecdh-nistp384-kyber-768r3-sha384-d00@openquantumsafe.org"
    "kyber-768-sha384"

    # category 2
    "sntrup761x25519-sha512@openssh.com"
    "sntrup761x25519-sha512"
    "sntrup761-sha512"

    # category 1
    "mlkem512-sha256"
    "x25519-ml-kem-512-sha256@openquantumsafe.org"
    "ecdh-nistp256-ml-kem-512-sha256@openquantumsafe.org"
    "x25519-frodokem-640-aesr2-sha256@openquantumsafe.org"
    "x25519-frodokem-640-shaker2-sha256@openquantumsafe.org"
    "ecdh-nistp256-frodokem-640-aesr2-sha256@openquantumsafe.org"
    "ecdh-nistp256-frodokem-640-shaker2-sha256@openquantumsafe.org"
    "frodokem-640-aes-sha256"
    "frodokem-640-shake-sha256"
    "x25519-bike-l1r4-sha512@openquantumsafe.org"
    "ecdh-nistp256-bike-l1r4-sha512@openquantumsafe.org"
    "bike-l1-sha512"
    "x25519-kyber-512r3-sha256-d00@amazon.com"
    "ecdh-nistp256-kyber-512r3-sha256-d00@openquantumsafe.org"
    "kyber-512-sha256"
  ];

  # Left in on purpose: a peer without the fork has to be able to connect.
  #
  # Deliberately absent, three of the 51 in `ssh -Q kex`: diffie-hellman-group1-sha1
  # (1024-bit MODP), and the two SHA-1 exchanges diffie-hellman-group14-sha1 and
  # diffie-hellman-group-exchange-sha1. The fork offers all three and they will
  # negotiate; they are left out because a client that can only reach them has bigger
  # problems than the KEX choice.
  kexClassic = [
    "curve25519-sha256"
    "curve25519-sha256@libssh.org"
    "ecdh-sha2-nistp256"
    "ecdh-sha2-nistp384"
    "ecdh-sha2-nistp521"
    "diffie-hellman-group-exchange-sha256"
    "diffie-hellman-group18-sha512"
    "diffie-hellman-group16-sha512"
    "diffie-hellman-group14-sha256"
  ];

  # Algorithms the fork does not add, listed so a reader can tell what is classic.
  signatureClassic = [
    "ssh-ed25519"
    "ecdsa-sha2-nistp256"
    "ecdsa-sha2-nistp384"
    "ecdsa-sha2-nistp521"
    "rsa-sha2-512"
    "rsa-sha2-256"
  ];

  # The names stock OpenSSH 10.6p2 also accepts, measured with `ssh -Q` on both
  # builds rather than reasoned out:
  #
  #   stock 10.6p2  ->  16 KEX, 16 host key algorithms
  #   the fork      ->  51 KEX, 40 host key algorithms
  #
  # All 16 of stock's KEX names are in the fork, so a stock client never trips on a
  # KEX name from this list. Host keys are the hard part: the overlap is 14 and all 14
  # are classic. Stock's `ssh-mldsa44-ed25519` and the fork's
  # `ssh-mldsa44-ed25519@openssh.com` are the same composite key under names neither
  # build will accept from the other, so there is no post-quantum host key a stock
  # client can be told to expect.
  #
  # These three KEX names are the post-quantum part of the intersection: ML-KEM
  # hybrids shipped upstream, plus NTRU. Used by `stockCompatibleClient` in
  # modules/default.nix; see docs/adr/0003.
  stockCompatibleKex = [
    "mlkem768x25519-sha256"
    "mlkem768nistp256-sha256"
    "sntrup761x25519-sha512@openssh.com"
  ];

  # Empty by measurement, not by assumption: filtering the host key overlap for
  # mldsa, falcon, mayo, slhdsa or mlkem returns nothing. A stock-compatible client
  # therefore has to fall back to a classic host key.
  stockCompatibleSignatures = signatureClassic;
in
{
  inherit
    signatureKeys
    signatureClassic
    kexPostQuantum
    kexClassic
    kexLevel
    stockCompatibleKex
    stockCompatibleSignatures
    ;

  # Wire names, in proposal order: post-quantum first, highest NIST security category
  # first. The module decides the `^` prefix, because `+` and `^` mean different things
  # and only `^` puts these ahead of OpenSSH's own defaults.
  signatureAlgorithms = map (k: k.wireName) signatureKeys;

  # The same order as numbers, so a check can assert the list is still sorted.
  signatureLevels = map (k: k.level) signatureKeys;

  kexAlgorithms = kexPostQuantum ++ kexClassic;

  # services.openssh.hostKeys entries. pathName is snake_case because the wire name
  # for the upstream composite contains `@` and dots, which make a bad filename.
  hostKeys = map
    (k: {
      type = k.keygenType;
      path = "/etc/ssh/ssh_host_${k.pathName}_key";
    })
    signatureKeys;

  counts = {
    signature = builtins.length signatureKeys;
    kexPostQuantum = builtins.length kexPostQuantum;
    kexClassic = builtins.length kexClassic;
  };
}
