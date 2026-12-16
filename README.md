# oqs-openssh

Post-quantum OpenSSH for NixOS: the [open-quantum-safe fork](https://github.com/open-quantum-safe/openssh) packaged so `services.openssh` and `programs.ssh` work unchanged, plus a module that puts every post-quantum algorithm the fork supports at the head of the proposal list on both sides of a connection.

25 post-quantum signature algorithms, 39 post-quantum key exchanges, all as a NixOS host key.

## Use it now

```nix
# flake inputs
inputs.oqs-openssh.url = "github:QuintenMuyllaert/oqs-openssh";

# a host's imports
imports = [ inputs.oqs-openssh.nixosModules.default ];

services.oqs-openssh.enable = true;
```

That is the whole thing. `services.openssh.enable`, `services.openssh.package`, `programs.ssh.package`, `services.openssh.hostKeys`, `PubkeyAcceptedAlgorithms`, `HostKeyAlgorithms` and `KexAlgorithms` are all set for you.

Then rebuild and check what a client actually negotiates:

```bash
sudo nixos-rebuild switch --flake .#yourhost
ssh -v yourhost true 2>&1 | grep 'kex:'
```

Expected on a host running this module, from a client also running it:

```
debug1: kex: algorithm: mlkem1024nistp384-sha384
debug1: kex: host key algorithm: ssh-mldsa-87
```

From stock OpenSSH 10.6p2 against the same server:

```
debug1: kex: algorithm: mlkem768x25519-sha256
debug1: kex: host key algorithm: ssh-ed25519
```

Stock 10.6p2 has no post-quantum host key name the fork accepts and no category-5 key
exchange, so a stock peer lands on the classic host key and on ML-KEM-768.

## Tests

```bash
nix flake check
```

Twelve checks — nine inline in `flake.nix`, three in `checks/`:

| check | what it proves |
| --- | --- |
| `package-layout` | the package has `etc/ssh/moduli`, `libexec/sftp-server`, `libexec/ssh-keysign`, and its `ssh-keygen` accepts `mldsa44-ed25519` and `ssh-mldsa-87` |
| `sshd-config` | keygens all 27 host keys the module asks for, then `sshd -t` accepts the generated `sshd_config` |
| `pq-at-the-head` | post-quantum is first in `sshd_config` **and** `ssh_config`, and `ModuliFile`/`Subsystem sftp` resolve inside the package |
| `priority-order` | both lists run highest NIST security category first, and every name in the inventory is one the fork implements |
| `classic-host-keys` | an ed25519 and an RSA host key are still there |
| `sshfs-wrapper` | `oqs-sshfs` passes `-o ssh_command=<oqs-openssh>/bin/ssh` |
| `sshfs-plain-client` | plain `sshfs` reaches the fork too, and stock openssh is not on its PATH |
| `gvfs-plain-client` | gvfs's sftp backend spawns the fork, not stock openssh — its ssh path is baked in at compile time, so no PATH trick reaches it |
| `stock-client-config` | with `stockCompatibleClient = true`, stock OpenSSH 10.6p2 parses the generated `ssh_config`, the fork parses it too, the server side still leads with post-quantum and still holds 27 host keys, and the default `ssh_config` is still one stock refuses |
| `selection` | the selection reproduces the shipped build, and a fork generated *from* the selection implements the same algorithm set |
| `selection-package` | a non-default selection reaches the C: the package changes, `sshd_config` offers the new composite, `ssh-keygen` generates it, `sshd -t` accepts a config holding all 28 host keys, the `oqs-sshfs` wrapper points at the selected fork, and gvfs's baked ssh path is the selected fork's own store path |
| `selection-ceiling` | a selection over the 26-key-type mask fails at eval, naming the signature, instead of failing in `ssh-keyscan.c` after a full dependency build |

Run one: `nix build .#checks.x86_64-linux.sshd-config --no-link --rebuild`.

`nix flake check` skips checks already in the store and can print `running 1 flake checks`.
That is not a pass of all twelve — `--rebuild` on the one you care about.

## What is in here

```
flake.nix                  outputs, the check system, twelve checks
overlay.nix                the package overlay — the real work
modules/default.nix        services.oqs-openssh.*, wires the package into sshd and ssh
modules/package.nix        overlay only, if you want to configure ssh yourself
lib/default-selection.nix  which algorithms this repo ships
lib/selection.nix          a selection in, generate.yml and the inventory out
lib/inventory.nix          every liboqs 0.16.0 algorithm, generated from liboqs' headers
lib/algorithms.nix         the default selection, run through lib/selection.nix
```

The split matters: `lib/default-selection.nix` is the only place an algorithm choice is
written. `lib/selection.nix` turns it into both the `generate.yml` the fork's generator
consumes and the lists the module writes, so a name cannot appear on one side and not the
other. The checks read the module's output and the built binary, not a copy of the names.

See `docs/adr/0007-one-selection-drives-build-and-config.md` for why this replaced a
hand-maintained inventory.

## Build the package on its own

```bash
nix build .#oqs-openssh       # the fork
nix build .#oqs-sshfs         # sshfs wrapped to use it
nix build .#oqs-openssh-kex-all  # the fork with every liboqs 0.16.0 KEM enabled
nix run .#oqs-openssh -- -V   # OpenSSH_10.4-2026-08_p1, Open Quantum Safe 2026-08
```

`oqs-openssh-kex-all` runs the fork's `oqs-template/generate.py` in `postPatch` from a
`generate.yml` built out of liboqs' own headers, so the YAML is the source of truth for the
package. It reports 107 KEX names against the shipped 51 — 56 added, none lost, and all 41
liboqs 0.16.0 KEMs negotiate end to end. Key types stay at 24, so `ssh -Q key-sig` is 46 in
both builds: the signature side is capped by `ssh-keyscan.c`'s key-type mask, which allows
26 key types. See `docs/adr/0006-key-type-mask-caps-algorithm-count.md`.

## Options

| option | default | what it does |
| --- | --- | --- |
| `enable` | `false` | turn the module on |
| `package` | `pkgs.oqs-openssh` | which OpenSSH to use |
| `hostKeys` | 25 post-quantum + ed25519 + rsa | written to `services.openssh.hostKeys` |
| `kexAlgorithms` | 39 post-quantum + 9 classic | written to both config files; `null` leaves them alone |
| `classicFallback` | `true` | keep OpenSSH's own algorithms available |
| `stockCompatibleClient` | `false` | write a client `ssh_config` stock OpenSSH 10.6p2 can parse; server side unchanged |
| `sshfs` | `false` | add `oqs-sshfs` to `environment.systemPackages`. Plain `sshfs` uses the fork too, on any host that enables the module |
| `algorithms` | `lib/default-selection.nix` | which algorithms the host uses. A selection, not a list of wire names: 16 KEM names and 10 signature names, each optionally with explicit composite partners. Changing it builds a different fork — see `docs/adr/0007` |

A selection entry is either a bare liboqs macro (`"ml_dsa_87"`) or an attrset giving a
signature its composite partners:

```nix
services.oqs-openssh.algorithms.sig = [
  "ml_dsa_87"
  "slh_dsa_pure_sha2_256f"
  { name = "falcon_1024"; mix = [ "ecdsa_nistp521" "rsa3072" ]; }   # adds ssh-rsa3072-falcon1024
  "mayo_5"
  # …
];
```

That one list decides the `generate.yml` the fork's generator consumes, the host keys sshd
is asked to generate, and the `HostKeyAlgorithms` / `KexAlgorithms` lines. It cannot drift
from the build, and `checks.selection-package` proves it does not. A selection needing more
than 26 key types is refused at eval time, naming the signature that crosses the line.

`classicFallback = false` replaces OpenSSH's defaults instead of prepending to them. That also drops certificate and security-key algorithms, and a client not running this fork gets `kex: host key algorithm: (no match)`.

## Versions

Built and tested on Nix 2.35.6, nixpkgs rev `e713fda5ec9f` (2026-11-29), pinned in `flake.lock`. The OpenSSH fork is pinned to `4c308eff` on branch `OQS-v10` (OpenSSH 10.4p1 + OQS 2026-08).

## Bumping the fork

Pick a commit from [OQS-v10](https://github.com/open-quantum-safe/openssh/commits/OQS-v10), then in `overlay.nix` update `rev`, `sha256`, and `version`. `version` must match `SSH_RELEASE` in the fork's `version.h`, because that is what `ssh -V` prints.

The build inherits nixpkgs' openssh patch list as it is today — `locale_archive.patch`, `dont_create_privsep_path.patch` and `openssh-auth-passwd-include-stdlib.patch` — plus `buildFlags = [ "SSH_KEYSIGN=ssh-keysign" ]`, which is how current nixpkgs resolves ssh-keysign through PATH instead of the older `ssh-keysign-8.5.patch`. All of them apply to `4c308eff`, so nothing is vendored. If a bump breaks one, `nix build .#oqs-openssh` fails in the patch phase and names it.

## The three things that make this non-obvious

**`services.openssh.package` has structural requirements.** The module defaults `settings.ModuliFile` to `${package}/etc/ssh/moduli` and points `Subsystem sftp` at `${package}/libexec/sftp-server`. A package built with `installFlags = sysconfdir=$(out)/etc` has no `etc/ssh` at all: `sshd` starts, and every connection fails. `overlay.nix` reuses nixpkgs' own `openssh/common.nix` with `etcDir = "/etc/ssh"`, which is the one line that makes the whole thing work.

**`^` and not `+`.** `+` appends to OpenSSH's defaults, `^` puts your list at the head of them. With `+` the classic algorithms stay first, and because OpenSSH picks the first algorithm the *client* proposed that the server also offers, the client wins with `ssh-ed25519`. Measured on a server holding both an ed25519 and an `ssh-mldsa-44` host key:

```
-o HostKeyAlgorithms=+ssh-mldsa-44   ->  ssh-ed25519
-o HostKeyAlgorithms=^ssh-mldsa-44   ->  ssh-mldsa-44
```

`^` also keeps the certificate and security-key entries OpenSSH ships by default, which a bare list drops.

**Stock OpenSSH on the same host cannot read the `ssh_config` this module writes.** It
validates algorithm names while parsing and exits 255 rather than skipping the line, so
any stock ssh on the machine dies before it connects. Wrapping the options in a `Host`
block does not help: validation happens whether or not the block matches. The overlap
between the two builds is 20 host key algorithms, all classic — the fork and stock 10.6
share no post-quantum host key name, and `ssh-mldsa44-ed25519` versus
`ssh-mldsa44-ed25519@openssh.com` are the same key under names that cannot negotiate.
Servers stay reachable by stock clients; stock clients running *on* the host do not work.
`docs/adr/0003` has the measurements and the `sshfs` bug this caused.

If a host has to keep plain `ssh`, `scp`, `sftp` and `git` working without the fork, set
`services.oqs-openssh.stockCompatibleClient = true`. The client file then holds only names
both builds accept — four key exchanges (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`,
`sntrup761x25519-sha512` and `sntrup761x25519-sha512@openssh.com`, all four in stock
10.6p2's own `ssh -Q kex`) and classic host keys — and the server keeps everything. The
list is computed as the intersection with the selection, so dropping `ml_kem_768` from the
selection shrinks it. Key exchange stays post-quantum in both directions; a post-quantum *user*
key is not offered. `kexAlgorithms = null` does not do this: the two signature lines are
enough for stock ssh to exit 255 on their own.

See `docs/adr/` for the reasoning behind all three.
