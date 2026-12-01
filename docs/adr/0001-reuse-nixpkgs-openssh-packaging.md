# Reuse nixpkgs' openssh packaging instead of writing a derivation

Status: accepted 2026-12-01

## Context

`services.openssh.package` is not just a package that contains an `sshd` binary. The NixOS module makes three structural demands on whatever you put there:

1. `services.openssh.settings.ModuliFile` defaults to `"${cfg.package}/etc/ssh/moduli"`.
2. `Subsystem sftp` points at `${cfg.package}/libexec/sftp-server`.
3. `systemd.services.sshd.path` includes `cfg.package`, and `sshd-keygen` calls `ssh-keygen` by name through that PATH.

The first version of this module built the OQS fork with `installFlags = [ "sysconfdir=$(out)/etc" ]` and `installTargets = "install-files"`. That produces a package with `bin/`, `sbin/` and `libexec/` and **no `etc/` at all**. The generated `sshd_config` then contained:

```
ModuliFile /nix/store/…-oqs-openssh-…/etc/ssh/moduli
```

pointing at a file that did not exist. `sshd` started, `sshd -t` was not run, and connections failed. Nothing in the NixOS output said why.

## Decision

Import nixpkgs' own `pkgs/tools/networking/openssh/common.nix` and pass the OQS fork as `src`, with `etcDir = "/etc/ssh"`.

```nix
import (opensshPkgPath + /common.nix) {
  pname = "oqs-openssh";
  version = "10.4-2026-08_p1";
  src = final.fetchFromGitHub { … };
  extraConfigureFlags = [ "--with-liboqs-dir=…" ];
} { etcDir = "/etc/ssh"; }
```

`common.nix` is a function that returns a derivation-maker, hence the double application.

## Consequences

We inherit, for free and in step with nixpkgs:

- the store layout, including `etc/ssh/{ssh_config,sshd_config,moduli}`
- `buildFlags = [ "SSH_KEYSIGN=ssh-keysign" ]` — ssh-keysign resolved through PATH, which is why it lives in `libexec`
- `dont_create_privsep_path.patch` and `locale_archive.patch`
- PAM and FIDO/U2F support, `--with-pid-dir=/run`, the `install-nokeys` target
- `passthru.tests`

Two things we add on top:

- `-Wno-implicit-function-declaration`. The fork's own added C code (`ssh-oqs.c`, `kexoqs.c`, `libcrux-mlkem-mldsa.c`) has implicit function declarations, and gcc 16 makes those hard errors. Relaxing only that warning is narrower than turning off `-Werror`.
- `--with-liboqs-dir` pointing at a `symlinkJoin` of `liboqs` and `liboqs.dev`. `liboqs.dev` carries the headers and pkg-config files but no `liboqs.so`; `configure.ac` wants to both `-I` the headers and link `-loqs`, so it needs one merged tree.

The cost is a coupling to nixpkgs internals: `common.nix` is not a public interface. If nixpkgs reorganises `pkgs/tools/networking/openssh/`, this breaks. `checks.package-layout` is what catches that.
