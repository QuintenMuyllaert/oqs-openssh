# AGENTS.md

## Commands

```bash
nix flake check                                  # all nine checks
nix build .#default                              # oqs-openssh
nix build .#oqs-openssh-kex-all                  # every liboqs 0.16.0 KEM enabled
nix build .#checks.x86_64-linux.sshd-config --no-link --rebuild
nix eval .#packages.x86_64-linux.oqs-openssh.name
nix flake update                                 # bump nixpkgs, then nix flake check
nix develop --command bash -c 'python3 scratch/gen-all.py kex-all > scratch/generate-kex-all.yml'
```

`scratch/gen-all.py` takes a mode: `kex-all` (all 41 KEMs, the fork's signatures),
`all` (all 41 KEMs and all 221 signatures — fails the build, see the ceiling trap),
`pure-N` (first N liboqs signatures, no composites) and `sig-N` (first N, with
composites). It reads the algorithm names, liboqs strings and NIST levels out of
liboqs' own headers, so the list is data, not typed.

The key-type ceiling, both sides:

```bash
nix build -f scratch/ceiling.nix --arg yml ./scratch/generate.yml --no-link   # 24 key types, builds
nix build -f scratch/ceiling.nix --arg yml ./scratch/ceiling-26.yml --no-link # 26, builds
nix build -f scratch/ceiling.nix --arg yml ./scratch/ceiling-27.yml --no-link # 27, fails
python3 scratch/ceiling-exact.py 26 > scratch/ceiling-26.yml                  # regenerate a fixture
python3 scratch/kt-ceiling.py                                                  # predict from the YAML
```

`ceiling-*.yml` is gitignored — regenerate it before a ceiling build. `nix build
--arg yml` paths are relative to the `-f` file's root, which is `scratch/`, so pass
`./scratch/...`. `--rebuild` is not a `nix flake check` flag; it is a `nix build` flag.

Nix 2.35.6. Flakes need `--extra-experimental-features 'nix-command flakes'` unless `experimental-features` is already in `nix.conf` (it is on the machine this repo is developed on).

`nix flake check` may print `running 0 flake checks` when everything is already in the store. That is not a pass — use `--rebuild` on the check you care about.

## Where the logic is

- `overlay.nix` — the package. This is where a build failure lives.
- `modules/default.nix` — the NixOS options and how they land in `sshd_config` / `ssh_config`.
- `lib/algorithms.nix` — every algorithm name in the repo. Nothing else should name one.
- `flake.nix` — outputs plus the nine checks, and two NixOS systems the checks read:
  `nixosConfigurations.check` (module defaults) and `nixosConfigurations.stockClient`
  (same module, `stockCompatibleClient = true`). Neither is bootable; they exist so the
  checks can read the generated `sshd_config` and `ssh_config`.

## Traps

**`common.nix` is applied twice.** It is a function returning a derivation-maker: `import (… + /common.nix) { pname = …; src = …; } { etcDir = "/etc/ssh"; }`. Dropping the second application loses `etc/ssh/moduli` and `sshd` silently stops serving.

**`etcDir = "/etc/ssh"` is the whole point.** Without it the package has no `etc/`, `services.openssh.settings.ModuliFile` points at a nonexistent path, and nothing in the NixOS output says so. `checks.package-layout` exists for this.

**`ssh-keysign` is in `libexec`, not `bin`.** Current nixpkgs uses `buildFlags = [ "SSH_KEYSIGN=ssh-keysign" ]` rather than the old `ssh-keysign-8.5.patch`. A check that looks for `bin/ssh-keysign` fails and is wrong, not the package.

**`^` not `+`.** `+` appends to OpenSSH's defaults, so classic algorithms stay first and the client negotiates `ssh-ed25519`. `^` puts the list at the head. See `docs/adr/0002-caret-not-plus.md`. Do not "simplify" this to `+`.

**The algorithm order is a decision, not a list order.** `checks.priority-order` fails the build if a category-2 scheme moves above a category-5 one. Levels are liboqs `claimed_nist_level`. See `docs/adr/0005-security-category-priority-order.md`.

**`services.openssh.settings.KexAlgorithms` is typed `null or (list of string)`.** Passing a joined string is a type error. `PubkeyAcceptedAlgorithms` and `HostKeyAlgorithms` are freeform and do take a string.

**`sshd_config` is `source`, `ssh_config` is `text`.** `config.environment.etc."ssh/sshd_config".text` is `null`. Reading `.text` off it and coercing gives `cannot coerce null to a string`.

**`lib.types.nullOr` needs parentheses around the inner type.** `nullOr listOf str` parses as `(nullOr listOf) str` and fails with "attempt to call something which is not a function but a set".

**`nixpkgs.extend` takes one function; `appendOverlays` takes a list.** `pkgs.extend [ overlay ]` fails with "All overlays passed to nixpkgs must be functions".

**`-Wno-implicit-function-declaration` is load-bearing.** gcc 16.2 makes these errors, and the fork's `ssh-oqs.c` and `kexgen.c` additions trip it. Removing the flag breaks the build with `implicit declaration of function 'sshkey_clear_pkey'`.

**`--with-liboqs-dir` needs a merged tree.** `liboqs.dev` has headers but no `liboqs.so`. Point configure at a `symlinkJoin` of `liboqs` and `liboqs.dev`.

**`ssh-keygen -t` names and wire names differ.** `ssh-keygen -t mldsa44-ed25519` works and produces `ssh-mldsa44-ed25519@openssh.com`; `ssh-keygen -t ssh-mldsa44-ed25519` fails with `unknown key type`. The composite `ssh-ecdsa-nistp256-mldsa-44` needs the `ssh-` prefix for both. `lib/algorithms.nix` records both fields per key.

## Bumping the OpenSSH fork

In `overlay.nix`: `rev`, `sha256`, and `version`. `version` must match `SSH_RELEASE` in the fork's `version.h` — that string is what `ssh -V` prints. Then `nix flake check`. nixpkgs' patch list applies to the pinned rev with offsets; if a bump breaks a patch the build fails in the patch phase and names it.

## Stock OpenSSH on the same machine

Stock OpenSSH 10.6p2 cannot parse the `ssh_config` this module writes: it validates
algorithm names at parse time and exits 255 with `Bad key types` / `Unsupported KEX
algorithm`. A `Host` block does not save it — validation happens whether or not the
block matches. `^` is fine; the fork-only names are not. See
`docs/adr/0003-stock-openssh-cannot-read-the-generated-ssh-config.md`.

The overlap is 20 host key algorithms, all classic, and all 16 of stock's KEX names.
`ssh-mldsa44-ed25519` (stock) and `ssh-mldsa44-ed25519@openssh.com` (fork) are the same
key with incompatible wire names, so the two builds cannot negotiate a post-quantum host
key with each other at all.

Consequence for anything that shells out to `ssh`: it must get the fork. `sshfs` is the
case that bit — nixpkgs wraps it with `--prefix PATH : "${openssh}/bin"`, a hardcoded
path to stock openssh, and plain `sshfs` then failed against this module's own sshd with
`read: Connection reset by peer`. The overlay rebinds `sshfs-fuse`'s `openssh` argument;
`pkgs.sshfs` is an alias of `pkgs.sshfs-fuse`, so it carries through. Do not drop that
override thinking `oqs-sshfs` is enough.

`gvfs` is the same problem through a different door: nixpkgs hardcodes its ssh at compile time
(`-DSSH_PROGRAM` in daemon/meson.build), so the string sits inside
`libexec/.gvfsd-sftp-wrapped` and neither PATH nor programs.ssh.package can reach it. The
overlay rebinds `gvfs`'s `openssh` argument too. On freedom these two were the only
stock openssh left in the system closure — `nix why-depends` showed
system-path -> gvfs -> openssh-10.6p2 and system-path -> kdeconnect -> sshfs -> openssh-10.6p2.
Both are gone after the rebind.

`services.oqs-openssh.stockCompatibleClient = true` is the escape hatch: it writes a client
`ssh_config` using only names both builds accept, and leaves the server side alone.
`kexAlgorithms = null` is **not** an escape hatch — the two signature lines alone make stock
ssh exit 255. A `Match` block is not one either: stock validates the value at parse time even
when the block does not select the host.

**Do not grep `ssh -G` output for post-quantum names.** Stock 10.6p2's own defaults contain
`ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert` and `~/.ssh/id_mldsa44_ed25519`. A check
that greps `-G` for `mldsa` fails on a correct file; `checks.stock-client-config` greps the
generated file.

**`checks` that run `ssh -F` must strip the `Include` line.** nixpkgs' ssh_config includes
systemd's drop-in by absolute store path, and ssh checks the owner of every file it reads.
Inside a build sandbox that file belongs to neither the build user nor a uid ssh accepts, so
ssh fails with `Bad owner or permissions` before it parses a single algorithm line.

**In OpenSSH 10.x the KEX code is not in `sshd`.** It is in `libexec/sshd-session` and
`libexec/sshd-auth`, the privsep children. `strings sshd | grep <debug text>` finds nothing
and the conclusion "the dump is not compiled in" is wrong. Check the libexec binaries.

**sshd's stderr must be a pipe, not a regular file, when a KEX debug build dumps blobs.**
`ssh_sandbox_child` (sandbox-rlimit.c) sets `RLIMIT_FSIZE = 0` in the privsep child, and that
limit applies to writes to regular files. `sshd -D > log 2>&1` makes the child inherit the
file, the first write past offset 0 raises SIGXFSZ (signal 25), and the session child dies
mid-KEX: `mm_reap: child terminated by signal 25`. Use `sshd -D 2>&1 | cat > log`.
`scratch/measure-blobs-pipe.sh` is the working form.

**`DEBUG_KEXECDH` is compile time, not `LogLevel`.** The shipped package has every
`dump_digest` compiled out, so `ssh -o LogLevel=DEBUG3` can never print a KEX blob. Build
with `-DDEBUG_KEXECDH` (scratch/debug-kexecdh.nix). The fork's own `kexmlkem768x25519.c` has
14 dumps behind the gate; the generated OQS modules have theirs commented out, and the
commented line uses `OQS_KEM_##ALG##_length_ciphertext`, which does not compile in the
generic functions — the length is `kem->length_ciphertext`.

**A standalone `.nix` that uses nixpkgs' `common.nix` needs `pkgs.callPackage` around the
import.** `import (… + /common.nix) { pname = …; src = …; }` returns a function that still
wants `fetchurl`, `lib` and the rest. Calling it directly fails with
`function 'anonymous lambda' called without required argument 'fetchurl'`.

**mawk has no interval regex, and awk's `$0 ~ label` reads `+` and `(` as metacharacters.**
`$0 ~ "kem pub + ec point"` never matches. Use `index($0, label)`.

**liboqs renamed HQC between 0.15.0 and 0.16.0.** 0.15.0 has `HQC-128/192/256` and builds
them off (`#undef OQS_ENABLE_KEM_hqc_128`); 0.16.0 has `HQC-1/3/5` and builds them on. The
fork's generated code spells the macro from `name:` in `generate.yml`, so the fork at
4c308eff cannot use 0.16.0's HQC without renaming the three blocks. See `docs/measured.md`.

**Backgrounding with `&` in a one-liner loses your variables.** `A=… && cmd &` ends the
shell at `&`; the next line sees `$A` as empty. Write a script.

**Inside `overlay.nix` the package set is `final`, not `pkgs`.** The overlay is
`final: prev:`. Writing `pkgs.callPackage` in it fails with `undefined variable 'pkgs'`,
and the error surfaces as "All overlays passed to nixpkgs must be functions", which points
at the wrong thing.

**`--rebuild` is a `nix build` flag, not a `nix flake check` flag.** `nix flake check
--rebuild` fails with `unrecognised flag '--rebuild'`. Rebuild one check with
`nix build .#checks.x86_64-linux.<name> --rebuild --no-link`.

**`--print-out-paths` lists every output, and the man page comes first.** Piping it to
`head -1` gives you the `-man` directory, and `$P/bin/ssh` does not exist. Filter out the
`-man` and `-dev` outputs before using the path.

**PerSourcePenalties kills a measurement loop.** sshd records a penalty against the source
when a connection disconnects unauthenticated, and after a few it refuses with
`kex_exchange_identification: banner line 0: Not allowed at this time`. A timing loop then
measures a connection refused in ~15 ms instead of a handshake, and the negotiated
algorithm line never appears. Put `PerSourcePenalties no` in the test `sshd_config`.
`scratch/measure-kex-time.sh` has it.

**The key-type ceiling is 26, not 64 and not 24.** `ssh-keyscan.c` switches on `int
c_keytype` and each key type gets `((uint64_t)1<<N)`, N starting at 6 and counting
composites. The mask is a `uint64_t` but the switch variable is an `int`, so each case
label is `1<<N` converted to `int`: `1<<31` is `INT_MIN`, distinct, not 0; `1<<32` and
`1<<33` are both 0. The first collision is at 32, so the last shift that works is 32 and
the ceiling is 26 key types. The shipped fork is at 24 (last shift 30) — two key types of
headroom. 25 and 26 build (with a `-Woverflow` warning); 27 fails with `duplicate case
value`. All 221 liboqs signatures give 513 key types and 487 duplicate case values.
Measured at 24, 25, 26, 27 and 513 with `scratch/ceiling.nix` and the fixtures from
`scratch/ceiling-exact.py`. See
`docs/adr/0006-key-type-mask-caps-algorithm-count.md`.

**A level-1 signature with no `mix_with` breaks `ssh-rsa.c`, not `ssh-keyscan.c`.**
`list_l1_rsa_hybrids.fragment` closes the `if (` paren only when the last enabled
signature *overall* has an RSA hybrid, so appending a level-1 sig with an empty `mix_with`
leaves the chain ending in `||` before `return SSH_DIGEST_SHA256;`: `expected expression
before 'return'`. This is what an earlier version of ADR 0006 mistook for the key-type
ceiling. Reproduce with `scratch/rsa-bug.py`. Ceiling fixtures must add level-5 signatures.

**`ssh -Q kex` counts more names than `generate.yml` has blocks.** The kex-all binary
reports 107; the generated file has 41 KEM blocks and 92 names. The extra 16 are the
classic names OpenSSH hardcodes, which are stock's own list. A check that counts
`generate.yml` blocks and expects `ssh -Q kex` to agree is wrong.

**`nix develop --command bash -c 'cd …'` starts at the workspace root.** A `cd` written
relative to a subdirectory fails, and if the generator was meant to run after it, the file
you read afterwards is the stale one. `cd scratch/fork-src` from inside `scratch/` gives
`No such file or directory` and the generator never ran.

## Algorithm counts

25 post-quantum signature types, 39 post-quantum KEX, 9 classic KEX, 27 host keys (25 post-quantum + ed25519 + RSA). `ssh -Q kex` on the fork reports 51; the 3 left out are `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1` and `diffie-hellman-group-exchange-sha1`.

`oqs-openssh-kex-all` enables all 41 liboqs 0.16.0 KEMs: `ssh -Q kex` reports 107, a strict superset of the shipped 51 (56 added, none lost). HQC, Classic McEliece, NTRU-HPS/HRSS and eFrodoKEM are all present. Key types stay at 24, so `ssh -Q key-sig` is 46 in both builds — the signature side is capped by the mask.

## Not touched

`lib/algorithms.nix` takes `{ }`, not `{ lib }`. It has no dependency on nixpkgs lib on purpose, so it can be read and diffed on its own.
