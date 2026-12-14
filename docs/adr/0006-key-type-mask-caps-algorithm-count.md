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
composites. The shipped fork's classic types are hardcoded at shifts 0 to 5, so the
fragment's first shift is 7. The switch that consumes these is on `int`:

```c
int c_keytype;		/* Only one of KT_* */
...
switch (c->c_keytype) {
```

The mask is a `uint64_t`, but the switch variable is an `int`, so each case label is the
conversion of `1<<N` to `int`. Measured with gcc against this toolchain:

```
1<<30  uint64=1073741824   as int=1073741824
1<<31  uint64=2147483648   as int=-2147483648
1<<32  uint64=4294967296   as int=0
1<<33  uint64=8589934592   as int=0
1<<34  uint64=17179869184  as int=0
```

`1<<31` is not 0 — it is `INT_MIN`, a distinct value, so it does not collide with
`KT_RSA` (`1<<0`). The first collision is at 32: `1<<32` and `1<<33` both convert to 0,
and gcc rejects the switch:

```
ssh-keyscan.c:415:9: error: duplicate case value
ssh-keyscan.c:381:9: warning: overflow in conversion from 'long unsigned int' to 'int'
    changes value from '4294967296' to '0' [-Woverflow]
```

So the last shift that does not collide is 32, and the ceiling is **26 key types**, not
24. The shipped fork is at 24 (last shift 30), so it has **two key types of headroom**,
not zero.

Measured on every step, with `scratch/ceiling.nix` and fixtures from
`scratch/ceiling-exact.py`, which places the key-type count on an exact number:

| key types | last shift | build | duplicate case values |
| --- | --- | --- | --- |
| 24 (shipped) | 30 | builds | 0 |
| 25 | 31 | builds | 0, one `-Woverflow` at `1<<31` |
| 26 | 32 | builds | 0, one `-Woverflow` at `1<<32` |
| 27 | 33 | **fails** | 1 |
| 513 (all 221 sigs) | 519 | **fails** | 487 |

The duplicate counts match the arithmetic exactly: every shift at or above 32 converts to
0, so a build with `count` key types emits `count - 26` duplicate case values once
`count > 26`. 27 gives 1, 513 gives 487. Both observed.

The 25th and 26th key types are not just compilable, they work: against a server holding
them, `ssh` negotiates `kex: host key algorithm: ssh-crossrsdp256balanced` and
`ssh-crossrsdp256fast`, and `ssh-keyscan -t` fetches both. The mask only gates
`ssh-keyscan`; `sshd` and `ssh` pick host keys from the proposal strings, not from
`KT_*`, which is why a shift-32 type works in a handshake even though its mask bit is
`1<<32`.

`KT_MAX` collides with the last key type in the shipped fork too (both `1<<30`), which
is harmless: `KT_MAX` is a limit, not a `case` label. `grep -c 'case KT_MAX'` is 0. At 26
key types `KT_MAX` is `1<<32`, which converts to 0 in the `do_one_host` loop
(`for (j = KT_MIN; j <= KT_MAX; j *= 2)`), and that loop is what feeds `conalloc` — so
the keyscan path is where a shift-32 type would actually be exercised, and it is where
the ceiling is felt.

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
accessible` warnings and no fatal, because each `-i` line errors and skips. The mask is
still the lower ceiling — 26 key types is 26 fragment calls, well under 100 — so the
identity limit is never reached.

## A second fork bug, found while building the ceiling fixtures

`oqs-template/ssh-rsa.c/list_l1_rsa_hybrids.fragment` closes the `if (` paren opened in
`ssh-rsa.c` only when the last enabled *signature in the whole list* also has an RSA
hybrid:

```jinja
strcmp(ident, "ssh-...") == 0 {%- if outer_loop_last and loop.last -%}){%- else %} || {%- endif %}
```

`outer_loop_last` is the last signature overall, not the last level-1 one. So enabling one
more level-1 signature with an empty `mix_with`, as the last enabled block, leaves the
chain ending in `||` immediately before `return SSH_DIGEST_SHA256;`:

```
ssh-rsa.c:342:17: error: expected expression before 'return'
ssh-rsa.c:346:1: error: expected expression before '}' token
```

Reproduced with `scratch/rsa-bug.py`. The shipped `generate.yml` does not hit it because
its last enabled signature is level 5. This is why the ceiling fixtures add level-5
signatures: a level-1 fixture fails in `ssh-rsa.c` before `ssh-keyscan.c` is ever reached,
which is what an earlier version of this ADR mistook for the key-type ceiling.

## Decision

Enable every KEX liboqs 0.16.0 ships, and leave the signature set at 24.

`scratch/gen-all.py` builds `generate.yml` from liboqs' own headers: the macro names, the
liboqs strings and `claimed_nist_level` are read as data, not typed. `kex-all` mode
enables all 41 KEMs with the fork's current 10 signatures — 24 key types, 92 KEX names,
inside the ceiling. `scratch/ceiling-exact.py` places the key-type count on an exact
number by adding level-5 signatures with no composites, which is what measures the
boundary. `pure-N` and `sig-N` modes in `gen-all.py` add the first N liboqs signatures;
`pure-N` adds them with no composites, which for a level-1 signature trips the
`ssh-rsa.c` bug above rather than the key-type ceiling.

The fork's `generate.yml` names are liboqs 0.15.0 names. On the 0.16.0 pin, 3 KEX blocks
(`hqc_128/192/256`) and 13 sig blocks (`dilithium_2/3/5`, `slh_dsa_*_simple`) name
algorithms that do not exist. They compile, and `OQS_KEM_new("hqc_128")` returns NULL at
runtime. The generator prunes them; HQC is `hqc_1/3/5` in 0.16.0, `dilithium_2/3/5` is
`ml_dsa_44/65/87`, `slh_dsa_*_simple` is `slh_dsa_pure_*`.

## Consequences

`nix build .#oqs-openssh-kex-all` gives 107 KEX names against the shipped 51, a strict
superset: 56 names added, none lost. HQC, Classic McEliece, NTRU-HPS/HRSS and eFrodoKEM
are all present.

Not just listed — negotiated. `scratch/measure-kex-sweep.sh` runs 95 wire names covering
all 41 liboqs 0.16.0 KEMs against one sshd, one algorithm per run, median of 3. Every row
negotiated the name it was asked for: 0 mismatches, 0 host-key mismatches, 0 server
restarts. Timings 114 to 378 ms, the slow end Classic-McEliece-8192128. The name list is
built by matching liboqs' own strings against `ssh -Q kex` with dashes stripped, so
ML-KEM-768 finds `mlkem768x25519-sha256` and Kyber512 finds `kyber-512-sha512`; 41 of 41
KEMs have at least one wire name. `scratch/kex-sweep-all.tsv` is the table.

The module's own config works on the kex-all build: all 27 host keys keygen, `sshd -t`
accepts the generated `sshd_config`, and the module's first KEX and first host key
negotiate — `mlkem1024nistp384-sha384` / `ssh-mldsa-87`. The module's 48 KEX names and 43
host key algorithms are all present in the kex-all binary, 0 missing.
`scratch/measure-module-config.sh` is the test.

The signature side cannot be widened past 26 key types without patching `ssh-keyscan.c`,
and the shipped fork is at 24. Options, in increasing cost: widen `c_keytype` to
`int64_t`, make the mask a bit array, or drop the composites from the mask. None is a
`generate.yml` edit, so "all signatures" is a fork patch, not a config change.

The generator is not run by the fork's build — the fork ships pre-generated C. So
`generate.yml` is only the source of truth when the generator is run.
`scratch/all-package.nix` runs it in `postPatch`, which is what makes the package
reproducible from the YAML.

Verified: `nix build .#oqs-openssh-kex-all` builds; all nine flake checks pass with
`--rebuild`; the generator reproduces the shipped source byte-for-byte from the shipped
`generate.yml`, so a diff after editing is the edit and not generator drift; the ceiling
is measured at 24, 25, 26, 27 and 513 key types with `scratch/ceiling.nix`, and the
duplicate-case counts match the int-conversion arithmetic at every one of them.
