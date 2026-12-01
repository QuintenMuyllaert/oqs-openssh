# Rebind hardcoded ssh consumers instead of accepting a mixed closure

Status: accepted 2026-12-01

## Context

`services.openssh.package` and `programs.ssh.package` control the sshd and the
`ssh` on PATH. They do not control a package that was built against
`pkgs.openssh` and baked the store path into its own binaries. On freedom, with
both options set to the fork, stock OpenSSH 10.6p2 was still in the system
closure:

```
$ nix why-depends /run/current-system /nix/store/…-openssh-10.6p2
/nix/store/…-nixos-system-freedom-27.05.20261129.e713fda
└───/nix/store/…-system-path
    └───/nix/store/…-gvfs-1.62.0
        └───/nix/store/…-openssh-10.6p2
```

and, before the sshfs override, a second path through
`system-path -> kdeconnect-kde -> sshfs-fuse -> openssh-10.6p2`.

This is not cosmetic. Stock ssh validates algorithm names while it parses
`/etc/ssh/ssh_config`, before it knows which host it is connecting to, and it
terminates rather than skipping the line (ADR 0003). So every one of these
binaries fails the moment it starts:

```
$ /nix/store/…-openssh-10.6p2/bin/ssh -G freedom
/etc/ssh/ssh_config line 10: Bad key types '+ssh-falcon512,ssh-falcon1024,ssh-mldsa-44,…'.
/etc/ssh/ssh_config line 11: Bad key types '+ssh-falcon512,ssh-falcon1024,ssh-mldsa-44,…'.
Unsupported KEX algorithm "mlkem1024nistp384-sha384"
/etc/ssh/ssh_config line 12: Bad SSH2 KexAlgorithms 'mlkem768x25519-sha256,…'.
/etc/ssh/ssh_config: terminating, 3 bad configuration options
$ echo $?
255
```

gvfs's sftp backend spawns exactly that binary. Its path is fixed at compile
time — nixpkgs applies `hardcode-ssh-path.patch` with
`ssh_program = "${lib.getBin openssh}/bin/ssh"`, which becomes
`-DSSH_PROGRAM="…/openssh-10.6p2/bin/ssh"` in `daemon/meson.build` and lands
inside `libexec/.gvfsd-sftp-wrapped`. No runtime setting reaches it.

Two ways out:

1. Accept a mixed closure. The daemon and the interactive client are the fork;
   gvfs's sftp backend, plain `sshfs` and anything else with a baked path keep
   stock ssh and simply do not work against a post-quantum host.
2. Rebind each consumer's `openssh` argument in the overlay, so the fork is the
   only OpenSSH in the closure.

## Decision

Rebind. The overlay now overrides `sshfs-fuse` and `gvfs`:

```nix
sshfs-fuse = prev.sshfs-fuse.override { openssh = oqs-openssh; };
gvfs = prev.gvfs.override { openssh = oqs-openssh; };
```

Both take `openssh` as a top-level argument, `gvfs` on 25.05, 26.05 and
unstable alike (`pkgs/by-name/gv/gvfs/package.nix` in all three trees), so one
overlay covers every channel the config repo pins.

`stockCompatibleClient` (ADR 0003) is the alternative for a host that must keep
stock ssh working, and it is a weaker fix for this specific problem: it makes
the client config parseable, but the stock binary is still the one gvfs spawns,
so the sftp backend still cannot reach a post-quantum server's post-quantum
host key. It solves "stock ssh on this machine can still connect"; the rebind
solves "there is no stock ssh on this machine".

## Consequences

Freedom's toplevel, built against the rebind, has 2402 paths in its closure and
zero of them are stock OpenSSH:

```
$ nix path-info -r /nix/store/…-nixos-system-freedom | grep -c 'openssh-10'
0
$ nix path-info -r … | grep oqs-openssh
/nix/store/…-oqs-openssh-10.4-2026-08_p1
/nix/store/…-oqs-openssh-10.4-2026-08_p1-man
```

The gvfs inside it hardcodes `…-oqs-openssh-10.4-2026-08_p1/bin/ssh`; the
sshfs-fuse it carries puts the fork's `bin` on its PATH.

The cost is maintenance: every override is a dependency on nixpkgs keeping
`openssh` as an overridable argument of that package. `checks.gvfs-plain-client`
and `checks.sshfs-plain-client` are what notice when it breaks — each greps the
built wrapper for the fork's path and for any *other* openssh path, so a nixpkgs
refactor that reintroduces stock ssh turns a check red rather than silently
shipping a broken sftp backend.

Two consumers were deliberately left alone. `vscode-fhs` and `gnupg` are in
freedom's closure but neither pulls an openssh binary: `nix path-info -r` on
each returns no openssh path, and `vscode-fhs`'s closure carries only
`libssh2`/`libssh`, which are different libraries. `git` takes `openssh` only
when built `withSsh = true`, which nixpkgs does not do for the default package.
Overriding a package that has no stock-ssh dependency is a maintenance cost with
no benefit, so those stay out.
