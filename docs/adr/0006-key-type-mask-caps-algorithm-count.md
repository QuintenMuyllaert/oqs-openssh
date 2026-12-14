# Enabling every liboqs algorithm is capped by ssh-keyscan's key-type mask

Status: accepted 2026-12-14

## Context

The question was whether the fork can carry every algorithm liboqs 0.16.0 ships. The
fork's generator is generic: `OQS_KEM_alg_{{ name }}`, `OQS_SIG_alg_{{ name }}`,
`KEY_{{ name|upper }}` and `sshkey_{{ sig['name']|replace('_','') }}_impl` all come out
of `name:` in `oqs-template/generate.yml`, so enabling a family is a YAML edit, not C
code. That made "all of them" look mechanical.

It is not. `ssh-keyscan.c` gives every key type a bit in a mask:

```c
///// OQS_TEMPLATE_FRAGMENT_ASSIGN_KT_MASKS_START
#define KT_FALCON_512 ((uint64_t)1<<7)
#define KT_RSA3072_FALCON_512 ((uint64_t)1<<8)
...
#define KT_MAX ((uint64_t)1<<{{ count.val }})
```

The generator starts the counter at 6 and adds one per key type, counting pure keys and
composites. The switch that consumes these is on `int`:

```c
int c_keytype;		/* Only one of KT_* */
...
switch (c->c_keytype) {
```

So `1<<31` overflows to 0, collides with `KT_RSA` (`1<<0`), and gcc rejects the switch:

```
ssh-keyscan.c:413:9: error: duplicate case value
ssh-keyscan.c:416:9: warning: overflow in conversion from 'long unsigned int' to 'int'
    changes value from '1099511627776' to '0' [-Woverflow]
```

The last shift that fits is 30. The shipped fork's last shift is 30
(`KT_ECDSA_NISTP521_MAYO_5`), so the fork is **exactly at the ceiling, with zero
headroom**: 24 key types.

Measured on both sides. `pure-1` — the shipped set plus one signature, 25 key types,
last shift 31 — fails the build with duplicate-case errors. The shipped 24 builds.
Enabling all 221 liboqs signatures gives 513 key types, fragment shifts 7 to 519, 489 of
them past 30 and 456 past 63, and the build fails with 20+ duplicate-case errors.

`KT_MAX` collides with the last key type in the shipped fork too (both `1<<30`), which
is harmless: `KT_MAX` is a limit, not a `case` label. `grep -c 'case KT_MAX'` is 0.

Three other limits were checked and are not binding at 24 key types:

- `PACKET_MAX_SIZE` is 2,500,000 (`packet.c:100`). The largest KEX exchange is
  Classic-McEliece-8192128 at 1,358,032 bytes (public key + ciphertext). It fits.
- Config line length. A 7,161-character `HostKeyAlgorithms` line parses and connects on
  the fork. The "all" line is 7,113 characters.
- `servconf_add_hostkey` grows its array with `opt_array_append2`, so the server side has
  no fixed count.

`SSH_MAX_IDENTITY_FILES` is 100 (`ssh.h:22`) and `readconf.c` calls `add_identity_file`
once per key type. The shipped fork's fragment makes 24 calls, so it is not binding at 24;
"all" makes 513. The calls sit in the default block, which runs when
`num_identity_files == 0`, and there is no file-existence guard, so the 101st call reaches
`fatal("Too many identity files specified (max 100)")`. That is read from the code: "all"
does not build, so the fatal is not observed. The `-i` path is measured and is not fatal:
101 `-i` options on the kex-all binary exits 255 with 101 `Identity file ... not
accessible` warnings and no fatal, because each `-i` line errors and skips. The mask is the
lower ceiling, so the identity limit is never reached: 24 key types is 24 fragment calls,
513 key types is 513.

## Decision

Enable every KEX liboqs 0.16.0 ships, and leave the signature set at 24.

`scratch/gen-all.py` builds `generate.yml` from liboqs' own headers: the macro names, the
liboqs strings and `claimed_nist_level` are read as data, not typed. `kex-all` mode
enables all 41 KEMs with the fork's current 10 signatures — 24 key types, 92 KEX names,
inside the ceiling. `pure-N` and `sig-N` modes enable the first N liboqs signatures, so
the key-type count can be placed on both sides of the ceiling.

The fork's `generate.yml` names are liboqs 0.15.0 names. On the 0.16.0 pin, 3 KEX blocks
(`hqc_128/192/256`) and 13 sig blocks (`dilithium_2/3/5`, `slh_dsa_*_simple`) name
algorithms that do not exist. They compile, and `OQS_KEM_new("hqc_128")` returns NULL at
runtime. The generator prunes them; HQC is `hqc_1/3/5` in 0.16.0, `dilithium_2/3/5` is
`ml_dsa_44/65/87`, `slh_dsa_*_simple` is `slh_dsa_pure_*`.

## Consequences

`nix build .#oqs-openssh-kex-all` gives 107 KEX names against the shipped 51, a strict
superset: 56 names added, none lost. HQC, Classic McEliece, NTRU-HPS/HRSS and eFrodoKEM
are all present. HQC-5 negotiates end to end:

```
debug1: kex: algorithm: hqc-5-sha512
debug1: kex: host key algorithm: ssh-mldsa-87
```

The signature side cannot be widened past 24 key types without patching `ssh-keyscan.c`.
Options, in increasing cost: widen `c_keytype` to `int64_t`, make the mask a bit array,
or drop the composites from the mask. None is a `generate.yml` edit, so "all signatures"
is a fork patch, not a config change.

The generator is not run by the fork's build — the fork ships pre-generated C. So
`generate.yml` is only the source of truth when the generator is run.
`scratch/all-package.nix` runs it in `postPatch`, which is what makes the package
reproducible from the YAML.

Verified: `nix build .#oqs-openssh-kex-all` builds; all nine flake checks pass with
`--rebuild`; the generator reproduces the shipped source byte-for-byte from the shipped
`generate.yml`, so a diff after editing is the edit and not generator drift; `pure-1`
(25 key types) fails the build and the shipped 24 does not.
