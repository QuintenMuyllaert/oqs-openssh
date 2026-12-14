# AGENTS.md

## Commands

```bash
nix flake check                                  # all nine checks
nix build .#default                              # oqs-openssh
nix build .#checks.x86_64-linux.sshd-config --no-link --rebuild
nix eval .#packages.x86_64-linux.oqs-openssh.name
nix flake update                                 # bump nixpkgs, then nix flake check
```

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

## Algorithm counts

25 post-quantum signature types, 39 post-quantum KEX, 9 classic KEX, 27 host keys (25 post-quantum + ed25519 + RSA). `ssh -Q kex` on the fork reports 51; the 3 left out are `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1` and `diffie-hellman-group-exchange-sha1`.

## Not touched

`lib/algorithms.nix` takes `{ }`, not `{ lib }`. It has no dependency on nixpkgs lib on purpose, so it can be read and diffed on its own.
