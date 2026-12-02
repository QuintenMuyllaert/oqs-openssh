# Priority order is NIST security category, highest first

Status: accepted 2026-12-02

## Context

`0002` settled *how* post-quantum algorithms get ahead of OpenSSH's defaults: `^`, on
both sides. It did not settle *which* post-quantum algorithm goes first. The inventory
in `lib/algorithms.nix` had grown in family order — the upstream composite, then ML-DSA,
then Falcon, then MAYO, then SLH-DSA, then the composites — which is how the schemes
happen to have been added to the file, not a ranking.

That mattered on freedom. The first algorithm in `HostKeyAlgorithms` was
`ssh-mldsa44-ed25519@openssh.com`, a category-2 key, while `ssh-mldsa-87`, a category-5
key the same fork can generate, sat fourth.

The category numbers are not my reading of a table. They are `claimed_nist_level` read
out of the liboqs the fork links against (0.15.0), by instantiating each scheme:

```c
OQS_SIG_new("ML-DSA-44") -> claimed_nist_level 2, alg_version "FIPS204"
OQS_SIG_new("ML-DSA-65") -> claimed_nist_level 3, alg_version "FIPS204"
OQS_SIG_new("ML-DSA-87") -> claimed_nist_level 5, alg_version "FIPS204"
OQS_SIG_new("Falcon-512")  -> claimed_nist_level 1, alg_version "20211101 with PQClean patches"
OQS_SIG_new("Falcon-1024") -> claimed_nist_level 5, alg_version "20211101 with PQClean patches"
OQS_SIG_new("MAYO-2") -> claimed_nist_level 1, alg_version "round2"
OQS_SIG_new("MAYO-5") -> claimed_nist_level 5, alg_version "round2"
OQS_SIG_new("SLH_DSA_PURE_SHA2_128F") -> claimed_nist_level 1, alg_version "FIPS205"
OQS_SIG_new("SLH_DSA_PURE_SHA2_256F") -> claimed_nist_level 5, alg_version "FIPS205"
OQS_KEM_new("ML-KEM-768")  -> claimed_nist_level 3, alg_version "FIPS203"
OQS_KEM_new("ML-KEM-1024") -> claimed_nist_level 5, alg_version "FIPS203"
OQS_KEM_new("sntrup761")   -> claimed_nist_level 2
OQS_KEM_new("BIKE-L5")     -> claimed_nist_level 5, alg_version "Additional - 01/07/2023"
```

Two things had to be measured before a category ranking meant anything.

**Does a bigger category cost anything?** No. Full handshakes against a fork `sshd`,
three runs each, localhost:

```
host key ssh-mldsa-44                          133 ms      3812-byte signature
host key ssh-mldsa-87                          135 ms      7299
host key ssh-mayo5                             135 ms      6592
host key ssh-falcon1024                        141 ms      3149
host key ssh-slhdsapuresha2256f                177 ms     50020
host key ssh-ecdsa-nistp521-slhdsapuresha2256f 179 ms     50376

kex mlkem768nistp256-sha256                    133 ms
kex mlkem1024nistp384-sha384                   134 ms
kex mlkem1024-sha384                           134 ms
kex bike-l5-sha512                             137 ms
kex curve25519-sha256                          136 ms
kex mlkem768x25519-sha256                      139 ms
kex frodokem-1344-shake-sha512                 141 ms
```

The spread is 133–179 ms, and it tracks signature size, not category: the two SLH-DSA-256f
keys, at a 50 KB signature, are the only pair above 141 ms. A 50 KB host key signature
negotiates and authenticates; SSH's packet cap does not reject it. Category 5 is not
expensive here.

**Does the server's order even matter?** Only for membership. `match.c` iterates the
client's proposal and returns the first name the server also offers, which is what
`0002` is about. Reordering `sshd_config` alone changed nothing: against a 25-key server
whose `HostKeyAlgorithms` led with `ssh-mldsa-87`, a client still on the old client list
negotiated `ssh-mldsa44-ed25519@openssh.com`. Reordering both sides gave `ssh-mldsa-87`.
The order in this record is therefore written to `programs.ssh` as well as
`services.openssh`, which is what the module already does.

## Decision

`lib/algorithms.nix` lists signature keys and key exchanges in descending NIST security
category. Inside a tie:

- **Signature keys:** standardised before candidate. ML-DSA (FIPS 204) and SLH-DSA
  (FIPS 205) are published standards; Falcon is FN-DSA, selected but not yet a published
  FIPS; MAYO is a round-3 candidate of the additional-signatures competition, and NIST IR
  8610 reports the 2025 wedge attack cost MAYO2 (its category-1 set) roughly 30 bits.
  Pure before composite.
- **Key exchange:** hybrid before pure, because a hybrid built on ML-KEM plus x25519 or
  a NIST curve still holds if either half breaks.

The resulting head of `HostKeyAlgorithms`:

```
ssh-mldsa-87, ssh-slhdsapuresha2256f, ssh-falcon1024, ssh-mayo5,
ssh-ecdsa-nistp521-mldsa-87, ssh-ecdsa-nistp521-slhdsapuresha2256f,
ssh-ecdsa-nistp521-falcon1024, ssh-ecdsa-nistp521-mayo5,        (category 5)
ssh-mldsa-65, ssh-mayo3, ssh-ecdsa-nistp384-mldsa-65, ssh-ecdsa-nistp384-mayo3,  (3)
ssh-mldsa-44, ssh-mldsa44-ed25519@openssh.com,
ssh-ecdsa-nistp256-mldsa-44, ssh-rsa3072-mldsa-44,              (2)
ssh-slhdsapuresha2128f, ssh-falcon512, ssh-mayo2, …              (1)
```

and of `KexAlgorithms`:

```
mlkem1024nistp384-sha384, mlkem1024-sha384,
ecdh-nistp521-frodokem-1344-aesr2-sha512@openquantumsafe.org, …  (5)
mlkem768x25519-sha256, mlkem768nistp256-sha256, mlkem768-sha256, … (3)
sntrup761x25519-sha512@openssh.com, …                            (2)
mlkem512-sha256, …                                               (1)
```

The set of names is unchanged; only the order moved. Verified by sorting both the old
and new lists and comparing.

`checks.priority-order` enforces it: both category lists must be non-increasing and must
head at 5, and every name in the inventory must appear in `ssh -Q key` or `ssh -Q kex`
on the built fork.

## Consequences

- **The composite drops from first to fourteenth.** `ssh-mldsa44-ed25519@openssh.com` is
  ML-DSA-44 plus Ed25519: category 2. It was first because NixOS's own
  `services.openssh.hostKeys` default lists it, which is a compatibility argument, not a
  security one. It costs nothing to move: stock OpenSSH 10.6p2 calls the same scheme
  `ssh-mldsa44-ed25519` without the `@openssh.com` suffix, and the fork rejects that
  name — `ssh-keygen -l` on a stock-generated composite key says *is not a public key
  file*. There is no stock interop to preserve in that position. Measured: a stock
  10.6p2 client against a server holding all 27 keys negotiates `ssh-ed25519` either
  way.
- **A stock client caps at category 3.** Stock 10.6p2 ships 16 KEX algorithms and none
  of them is category 5; `mlkem768x25519-sha256` is its best. Leading with
  `mlkem1024nistp384-sha384` does not break stock peers — the client proposes, the
  server matches the first shared name — but it does not raise them either:

  ```
  fork client  -> mlkem1024nistp384-sha384   ssh-mldsa-87
  stock client -> mlkem768x25519-sha256      ssh-ed25519
  ```

  Both measured against a server built from this module's own generated `sshd_config`.
- **The host key is not the session's security level.** Host keys authenticate the
  server; the session key comes from KEX. A category-5 host key with a category-3 KEX
  gives a category-3 session. Ranking host keys without ranking KEX is decoration, so
  both lists move together.
- **Composites rank below the pure key of the same category.** `ssh-oqs.c:ssh_generic_verify`
  splits the signature and requires both halves to verify, so a composite is never
  stronger than its post-quantum part and adds a classical assumption a CRQC does break.
  Their stated purpose — a peer that can only check ECDSA or RSA — does not apply on
  this system: that peer needs the fork anyway to check the post-quantum half.
- **`ssh-slhdsapuresha2256f` is second despite a 50 KB signature.** It is the only
  category-5 scheme here whose security does not rest on structured lattices. If a
  lattice break lands it is the one that survives, and 177 ms is not a reason to put it
  behind Falcon or MAYO.
- **`family` labels were wrong and are corrected.** The file said `SLH-DSA-SHAKE-128f`
  and `SLH-DSA-SHAKE-256f`. The fork maps `ssh-slhdsapuresha2*` to
  `OQS_SIG_alg_slh_dsa_pure_sha2_*`, SHA-2, not SHAKE. The wire names are unaffected.
- **Order changes host key identity.** Reordering does not change which keys exist, but
  the first key sshd offers is now `ssh-mldsa-87` rather than the composite. Clients
  with an `known_hosts` entry recorded under the old type will report
  `Offending … key` on the switch. That is a known_hosts bookkeeping problem, not a
  downgrade, and it is the same problem any host key change causes.
