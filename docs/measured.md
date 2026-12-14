# Measurements on the fork at 4c308eff

Everything here was read off the built package, the fork's own source, or liboqs
0.15.0. Nothing is copied from a README. Scripts live in `scratch/`.

## Counts

```
fork   ssh -Q kex     51     stock  ssh -Q kex      16
fork   ssh -Q sig     35     stock  ssh -Q sig      11
fork   ssh -Q key-sig 46     stock  ssh -Q key-sig  22
```

KEX overlap is 16, all of them in stock's list. The fork has 35 KEX names stock
does not. `ssh -Q kex` on the fork reports 51; the default proposal has 9 classic
names, so the 3 SHA1 `diffie-hellman` entries are in the build but not in the
defaults.

Host key names overlap on 20, all classic. The fork has 2 that stock does not
(`ssh-mldsa44-ed25519@openssh.com` and its cert form), stock has 26 the fork does
not. `ssh-mldsa44-ed25519` (stock) and `ssh-mldsa44-ed25519@openssh.com` (fork)
are the same key under names that cannot negotiate with each other, so the two
builds share no post-quantum host key.

`scratch/kex-map.tsv` is rebuilt from `ssh -Q kex` by `scratch/build-kex-map.sh`.
The old map had 7 HQC rows and 3 `mldsa-*` rows that the binary rejects, and was
missing 12 classic rows. It is generated now so it cannot drift.

## NIST 4th round

Five algorithms have been selected. Three are final (FIPS 203 ML-KEM, FIPS 204
ML-DSA, FIPS 205 SLH-DSA, published 2024-08-13), FIPS 206 FN-DSA/FALCON is still
a draft, and HQC was selected 2025-03-11 as the KEM backup with a draft expected
early 2026. Round 4 candidates were BIKE, Classic McEliece, HQC and SIKE; SIKE
was broken on 2022-08-05.

Against the fork:

| scheme | in liboqs 0.15.0 | in the fork |
|---|---|---|
| ML-KEM | yes | yes, 3 variants, 8 KEX names |
| ML-DSA | yes | yes, 3 variants, 3 key types + 3 composites |
| SLH-DSA | yes | yes, 2 variants, 2 key types + 2 composites |
| FALCON | yes | yes, 2 variants, 2 key types + 2 composites |
| HQC | `#undef OQS_ENABLE_KEM_hqc_128/192/256` | declared, `enable: false` |
| BIKE | yes | yes, 3 variants, 7 KEX names |
| Classic McEliece | yes, 12 variants | not declared at all |

HQC is the interesting one, and it is off in three places at once, so flipping
one flag does not enable it:

1. **The fork's template.** `generate.yml` has all three HQC blocks with
   `enable: false`, so the generator never emits the names. `kex-names.c` at
   4c308eff has zero `hqc` strings, and `ssh -Q kex` on the built fork has zero
   HQC rows (51 names, none HQC).
2. **liboqs 0.15.0, what the fork links.** `oqsconfig.h` has
   `#undef OQS_ENABLE_KEM_hqc_128/192/256` and `nm -D liboqs.so` finds 0 HQC
   symbols, against 246 McEliece, 153 NTRU, 39 Kyber, 30 FrodoKEM, 15 ML-KEM,
   15 BIKE, 5 sntrup761. `OQS_KEM_new("HQC-128")` returns NULL at runtime.
3. **The names moved.** liboqs 0.16.0 (the current nixpkgs tip, and the pin
   this flake resolves to) builds HQC in — `#define OQS_ENABLE_KEM_HQC 1`,
   `OQS_KEM_hqc_1_encaps` … `OQS_KEM_hqc_5_decaps` present, 15 symbols — but
   the schemes were renamed: `kem.h` in 0.16.0 defines `OQS_KEM_alg_hqc_1`,
   `OQS_KEM_alg_hqc_3`, `OQS_KEM_alg_hqc_5`, and the `hqc_128/192/256` macros
   are gone. The fork's generated code calls `OQS_KEM_new(OQS_KEM_alg_…)` with
   the macro spelled from `name:` in `generate.yml` (`kexoqs.c:172` is
   `OQS_KEM_alg_frodokem_640_aes` for `name: 'frodokem_640_aes'`), so setting
   `enable: true` on the 4c308eff template emits `OQS_KEM_alg_hqc_128`, which
   does not exist in 0.16.0. That is a compile error, not a silent no.

So enabling HQC is a template patch (rename `hqc_128`→`hqc_1`, `hqc_192`→`hqc_3`,
`hqc_256`→`hqc_5` and flip `enable`), not a cmake flag. Measured sizes from
`scratch/probe16` against liboqs 0.16.0, in `scratch/hqc-0.16.tsv`:

```
HQC-1  L1  pub 2241   ct 4433   ss 32
HQC-3  L3  pub 4514   ct 8978   ss 32
HQC-5  L5  pub 7237   ct 14421  ss 32
```

A pure HQC-5 KEX exchanges 21,658 bytes (7237 + 14421), well inside
`PACKET_MAX_SIZE`; the nistp521 hybrid form is 21,924. HQC-5 is category 5, so
under the priority order of `docs/adr/0005` it joins the top band. For scale, the
fork's category-5 exchanges run 3,136 bytes (`mlkem1024-sha384`) to 43,418
(`ecdh-nistp521-frodokem-1344-aesr2-sha512`), so HQC-5 would sit near the bottom
of that band.

The patch was built, not argued: `scratch/hqc-test.nix` builds the fork from a
tree with `hqc_128/192/256` renamed to `hqc_1/3/5`, `enable: true`, and the
fork's own `oqs-template/generate.py` run over it. It compiles against the
liboqs nixpkgs currently pins (0.16.0) and `ssh -Q kex` on the result reports
**58** names, 7 of them HQC:

```
hqc-1-sha256
x25519-hqc-1-sha256@openquantumsafe.org
hqc-3-sha384
hqc-5-sha512
ecdh-nistp256-hqc-1-sha256@openquantumsafe.org
ecdh-nistp384-hqc-3-sha384@openquantumsafe.org
ecdh-nistp521-hqc-5-sha512@openquantumsafe.org
```

All 7 negotiate. Timings (`scratch/hqc-kex-measured.tsv`, same method as
`measure-kex.sh`: one ed25519 host key, one algorithm per run, median of 3,
localhost):

```
hqc-1 pure / x25519 / ecdh-nistp256   115  118  114 ms
hqc-3 pure / ecdh-nistp384            128  128 ms
hqc-5 pure / ecdh-nistp521            152  152 ms
```

Controls in the same session, on the same patched fork, to rule out drift:

```
mlkem1024-sha384   107   mlkem768x25519-sha256  113
bike-l5-sha512     112   frodokem-1344-aes-sha512 111
hqc-5-sha512       151  152
```

This is the first counterexample to "the cost of post-quantum KEX is the bytes,
not the time". HQC-5 carries 21,658 bytes — half of FrodoKEM-1344's 43,152 — and
costs 40 ms more. The extra time is the KEM, not the wire: HQC is code-based, and
its decapsulation is a syndrome decode over a large field, where ML-KEM, BIKE and
FrodoKEM are all lattice KEMs with a much cheaper decap. So HQC is the scheme to
measure, not assume: it is the cheapest on bytes and the most expensive in time.

The 40 ms is not a machine artifact. The controls above ran in the same session
on the same patched fork, and HQC-5 measured 151 and 152 ms on two separate
sweeps while every lattice KEX stayed in 107–113.

Classic McEliece is not in `generate.yml` at all — the family is absent, not
disabled. It is not a packet-size problem: `packet.c:100` sets
`PACKET_MAX_SIZE (2500 * 1024)` = 2,500,000 bytes, and the smallest variant
(348864, level 1) has a 261,120-byte public key and a 96-byte ciphertext, so a
pure McEliece KEX would exchange ~261,216 bytes and fit. The largest exchange the
fork does have is 43,418 bytes (`ecdh-nistp521-frodokem-1344-aesr2-sha512`).
McEliece-8192128 (level 5) has a 1,357,824-byte public key, which also fits,
though a 1.3 MB blob on every connection is a different argument.

## Shared secret size

The rule is not "the hash output". It is two rules, and they split on whether the
KEX is hybrid:

- **pure KEX** (`mlkem1024-sha384`, `frodokem-640-aes-sha256`, …): the shared
  secret is the raw KEM secret, `kem->length_shared_secret`. `kexoqs.c:103` puts
  it on the buffer with no hash.
- **hybrid KEX** (`ecdh-*`, `x25519-*`, `mlkem768x25519-sha256`,
  `sntrup761x25519-sha512`): the KEM secret and the classical shared key are
  concatenated and hashed. `kexoqsecdh.c:277-287` is the code. The result is
  `ssh_digest_bytes(kex->hash_alg)` — 32 for sha256, 48 for sha384, 64 for sha512.

Checked against all 39 PQC rows in `scratch/kex-table.tsv` plus the 9 classic
rows: every one matches. The liboqs values come from `scratch/probe`, which reads
`length_shared_secret` out of the liboqs the fork links against.

The consequence is that FrodoKEM's KEM secret is smaller than its hash:
FrodoKEM-640 gives 16 bytes, 976 gives 24, 1344 gives 32. A pure FrodoKEM KEX
therefore has a 16/24/32-byte shared secret, while the hybrid form of the same
scheme gets 32/48/64. ML-KEM, Kyber, BIKE and sntrup761 all give 32 raw, so the
hybrid form is the one that widens them to 48 or 64.

## Signature sizes: three numbers, not one

There are three different sizes people quote for a signature, and they are not
the same. `scratch/sig-table.tsv`'s `sig_bytes` is the size of the file
`ssh-keygen -Y sign` writes. That file is an SSHSIG container, and it embeds the
public key blob. So `ssh-mldsa-87`'s 7299 is 2612 (pubkey) + the signature +
framing. It is not what goes on the wire.

`scratch/sig-wire.tsv` is the wire signature, parsed out of the SSHSIG container.
The SSHSIG signature field is `string(algname) + string(sig)`, which is exactly
what the wire sends, so `sig_wire = 4 + lenp` where `lenp` is the length of that
field.

| key type | pub on wire | sig on wire | PQ sig bytes | SSHSIG file |
|---|---|---|---|---|
| ssh-mldsa-87 | 2612 | 4651 | 4627 | 7299 |
| ssh-mldsa-65 | 1972 | 3333 | 3309 | 5341 |
| ssh-mldsa-44 | 1332 | 2444 | 2420 | 3812 |
| ssh-slhdsapuresha2256f | 94 | 49890 | 49856 | 50020 |
| ssh-slhdsapuresha2128f | 62 | 17122 | 17088 | 17220 |
| ssh-falcon1024 | 1815 | 1295 | 1269 | 3146 |
| ssh-falcon512 | 918 | 682 | 657 | 1636 |
| ssh-mayo5 | 5571 | 985 | 964 | 6592 |
| ssh-mayo3 | 3003 | 702 | 681 | 3741 |
| ssh-mayo2 | 4929 | 207 | 186 | 5172 |
| mldsa44-ed25519 | 1383 | 2527 | 2484 | 3946 |
| ssh-ed25519 | 51 | 87 | 64 | 174 |
| ssh-rsa (3072, ssh-keygen's default) | 407 | 408 | 384 | 851 |

For the fixed-length schemes the PQ signature bytes equal liboqs'
`length_signature` exactly: ML-DSA-44 2420, ML-DSA-65 3309, ML-DSA-87 4627,
SLH-DSA-256f 49856, SLH-DSA-128f 17088, MAYO-2 186, MAYO-3 681, MAYO-5 964.
Falcon is variable-length, so the measured value sits below liboqs' bound
(Falcon-1024 1269 vs 1462, Falcon-512 657 vs 752).

Composite framing, from `ssh-oqs.c:353-367`: the signature blob is
`u32(len_classical) + classical + u32(len_pq) + pq`, where each half is itself
`string(algname) + string(sigbytes)`. `ssh_generic_verify` splits them the same
way and requires both halves to verify.

Composite overhead over the pure PQ key, measured per composite (from
`scratch/sig-wire.tsv`):

| composite | pub | sig |
|---|---|---|
| ssh-ecdsa-nistp256-mldsa-44 | +96 | +115 |
| ssh-ecdsa-nistp256-slhdsapuresha2128f | +96 | +126 |
| ssh-ecdsa-nistp256-falcon512 | +96 | +118 |
| ssh-ecdsa-nistp256-mayo2 | +96 | +113 |
| ssh-ecdsa-nistp384-mldsa-65 | +128 | +148 |
| ssh-ecdsa-nistp384-mayo3 | +128 | +144 |
| ssh-ecdsa-nistp521-mldsa-87 | +164 | +182 |
| ssh-ecdsa-nistp521-slhdsapuresha2256f | +164 | +193 |
| ssh-ecdsa-nistp521-falcon1024 | +164 | +179 |
| ssh-ecdsa-nistp521-mayo5 | +164 | +180 |
| ssh-rsa3072-mldsa-44 | +404 | +407 |
| ssh-rsa3072-slhdsapuresha2128f | +404 | +407 |
| ssh-rsa3072-falcon512 | +404 | +406 |
| ssh-rsa3072-mayo2 | +404 | +407 |

The pub column is exact arithmetic. A composite public key blob is
`string(algname) + string(classical fields) + string(pq_pubkey)`, where the
classical fields are `string(curve) + string(point)` for an ECDSA composite and
`string(e) + string(n)` for an RSA one. The overhead is the algname delta plus
each classical field with its 4-byte prefix: nistp256 `(15)+(4+8)+(4+65) = 96`,
nistp384 `(15)+(4+8)+(4+97) = 128`, nistp521 `(15)+(4+8)+(4+133) = 164`, rsa3072
`(8)+(4+3)+(4+385) = 404`. The algname delta is the length of `ecdsa-nistpNNN-`
(15) or `rsa3072-` (8); point sizes are the EC group encoding, 65/97/133.
`scratch/check-overhead.sh` runs this against the table: 14 composites, 0
mismatches.

The sig column is the classical half plus the two u32 length prefixes:
`16 + len(clsAlg) + clsSig`. `clsAlg` is `ssh-rsa` (7) for an RSA composite and
the composite wireName for an ECDSA one, because `ssh_generic_sign` signs with the
composite key's own impl. So RSA composites are `16 + 7 + 384 = 407`, measured 407
on three of four. `scratch/check-sigoverhead.sh` reports 0 classical-part
mismatches across all 14.

The measured deltas drift 1–2 bytes from the formula because both the ECDSA and
Falcon signature halves are variable-length: ECDSA is DER-encoded so `r` and `s`
shrink when the high bit is clear, and Falcon signatures are not fixed. The check
script reports the drift explicitly, e.g. `ssh-ecdsa-nistp521-falcon1024` measured
179 against a classical part of 184, so the Falcon half signed 5 bytes short of
the standalone Falcon-1024 key. The overhead is not a constant for those schemes;
for ML-DSA, SLH-DSA and MAYO composites it is.

## Handshake time

`scratch/kex-table.tsv`'s timings come from `scratch/measure-kex.sh`: one server
with an ed25519 host key, one KEX algorithm per run, so the key exchange is the
only variable. Three runs per algorithm, localhost.

```
PQC    n=39  min=106  max=116  mean=109.9 ms
classic n=9  min=107  max=162  mean=120.0 ms
```

The classic breakdown shows where the mean comes from:

```
107 ecdh-sha2-nistp256        110 curve25519-sha256@libssh.org
107 ecdh-sha2-nistp521        110 diffie-hellman-group14-sha256
108 ecdh-sha2-nistp384        111 curve25519-sha256
118 diffie-hellman-group16-sha512
147 diffie-hellman-group18-sha512
162 diffie-hellman-group-exchange-sha256
```

So the post-quantum KEX are in the same band as ECDH and curve25519, and faster
than the large `diffie-hellman-group` exchanges. FrodoKEM-1344, the largest
exchange in the fork at 43,418 bytes, negotiates in 116 ms. The cost of post-quantum
KEX is the bytes on the wire, not the time.

`scratch/handshake-measured.tsv` is a different sweep: 25 host key types, one
handshake each, all negotiating `mlkem768x25519-sha256` because that is the head of
the server's default KEX list. There the KEX is constant and the signature is the
variable, so the timings track signature size:

```
ssh-mayo2                  sig_wire=   207  handshake=114
ssh-mldsa-87               sig_wire=  4651  handshake=113
ssh-slhdsapuresha2128f     sig_wire= 17122  handshake=137
ssh-slhdsapuresha2256f     sig_wire= 49890  handshake=148
ssh-ecdsa-nistp521-slhdsapuresha2256f sig_wire=50083 handshake=150
```

Everything under ~5000-byte signatures lands in 112–118 ms. SLH-DSA is the outlier
at 137–150 ms, which is the 17 KB and 50 KB signature, not the scheme's verification
cost — SLH-DSA verify is fast, the packet is large. Keygen time is separate and
measured in the same table: ML-DSA 6–8 ms, Falcon 13–26 ms, SLH-DSA 8–10 ms,
`ssh-rsa3072-*` composites 88–225 ms (the RSA keygen dominates, not the PQ part).

## What DEBUG3 does not show

`ssh -o LogLevel=DEBUG3` works — 31 debug3 lines captured on a
`mlkem1024nistp384-sha384` handshake. What is not there is the blob. The reason
is not that the fork has no debug statements; the first count here measured
`debug(` and the KEX modules use `dump_digest`, which is the thing that prints a
blob:

```
kexmlkem768x25519.c  dump_digest=14  #ifdef DEBUG=8
kexecdh.c           dump_digest=1   #ifdef DEBUG=4
kexgex.c            dump_digest=1   #ifdef DEBUG=2
kexoqs.c            dump_digest=1   #ifdef DEBUG=1
kexoqsecdh.c        dump_digest=1   #ifdef DEBUG=2
kexoqsx25519.c      dump_digest=0   #ifdef DEBUG=0
```

The gate is `#ifdef DEBUG_KEXECDH`, a **compile-time** flag, so the shipped
package has every one of them compiled out. `strings` on the built `sshd-session`
finds zero copies of the dump text, and DEBUG3 has nothing to print. The
`dump_digest` in `kexoqs.c` is commented out in the source:

```c
  /* #ifdef DEBUG_KEXECDH
    dump_digest("server cipher text:", ciphertext, OQS_KEM_##ALG##_length_ciphertext);
    #endif */
```

`OQS_KEM_##ALG##_length_ciphertext` is a leftover from the per-algorithm code
shape; in the generic functions the length is `kem->length_ciphertext`, so the
commented line would not compile even if uncommented.

Building the pinned rev with `-DDEBUG_KEXECDH` and no source change
(`scratch/debug-kexecdh.nix`) makes the fork's own `mlkem768x25519` module print
its blobs. Measured on a live handshake (`scratch/measure-blobs.sh`):

```
mlkem768x25519-sha256
  client public key mlkem768:  1184   = ML-KEM-768 length_public_key
  client public key c25519:      32   = CURVE25519_SIZE
  server cipher text:          1088   = ML-KEM-768 length_ciphertext
  encoded shared secret:          36   = u32 length + 32-byte sha256
```

That last line is the shared-secret rule read off the wire, not inferred: 4 + 32
for a sha256 hybrid. The same build prints **nothing** for a pure OQS KEX
(`mlkem1024-sha384`), because the generated modules have the gate commented out.
Uncommenting it with the corrected length, plus a client-key dump in
`kex_kem_generic_keypair` and concatenated-blob dumps in `kexoqsecdh.c`, gives
the HQC blobs (`scratch/hqc-debug.nix`):

```
hqc-1-sha256   client pub 2241   server ct 4433
hqc-3-sha384   client pub 4514   server ct 8978
hqc-5-sha512   client pub 7237   server ct 14421
```

Every one equals liboqs' `length_public_key` / `length_ciphertext` for that
scheme, read independently by `scratch/probe16`. So the sizes in
`scratch/kex-table.tsv` are confirmed from two directions: the library's own
table, and the bytes on the wire.

The hybrid blobs confirm the `xchange_bytes` formula the same way. Patching
`kexoqsecdh.c` to dump the concatenated buffer at the point it is built:

```
ecdh-nistp256-hqc-1   client 2306 = 2241 + 65    server 4498 = 4433 + 65    xchange 6804
ecdh-nistp384-hqc-3   client 4611 = 4514 + 97    server 9075 = 8978 + 97    xchange 13686
ecdh-nistp521-hqc-5   client 7370 = 7237 + 133   server 14554 = 14421 + 133 xchange 21924
x25519-hqc-1          client 2273 = 2241 + 32    (CURVE25519_SIZE)
```

Which side a dump prints on is a privsep fact: `keypair` runs on the client,
`dec` runs on the client, `enc` runs on the server. The server-side dump is
readable, but only if sshd's stderr is a **pipe**. `ssh_sandbox_child`
(`sandbox-rlimit.c:58`) sets `RLIMIT_FSIZE = 0` in the privsep child, and
`RLIMIT_FSIZE` applies to writes to regular files. Redirecting sshd to a
regular log file makes the child inherit that fd, so the first write past offset
0 raises SIGXFSZ (signal 25) and the session child dies mid-KEX:

```
$ sshd -f sshd_config -D > server.log 2>&1
debug1: SSH2_MSG_KEX_ECDH_INIT received [preauth]
mm_reap: child terminated by signal 25
```

With stderr through a pipe the limit does not apply, the child survives, and the
server's blob prints. `scratch/measure-blobs-pipe.sh` does that;
`scratch/measure-blobs-both.sh` (file redirect) is the one that crashes. A
control: a 20-byte `fprintf` in the same place crashed the same way, so it is
the redirect, not the size of the dump.

All seven HQC KEX, measured from both sides, in `scratch/hqc-blobs.tsv`:

```
hqc-1 pure          pub 2241  ct 4433   xchange 6674
x25519-hqc-1        2273      4465      xchange 6738   (+32 CURVE25519_SIZE)
ecdh-nistp256-hqc-1 2306      4498      xchange 6804   (+65)
hqc-3 pure          pub 4514  ct 8978   xchange 13492
ecdh-nistp384-hqc-3 4611      9075      xchange 13686  (+97)
hqc-5 pure          pub 7237  ct 14421  xchange 21658
ecdh-nistp521-hqc-5 7370      14554     xchange 21924  (+133)
```

Every blob equals liboqs' `length_public_key` + the classical point size, and
`client_blob + server_blob` equals `kem_pub + kem_ct + 2*classical_pt` for all
seven. That is the formula measured on the wire, not computed from the table.
