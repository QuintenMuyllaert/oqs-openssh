# Stock OpenSSH cannot read the ssh_config this module writes

Status: accepted 2026-12-01

## Context

`0002` established that a *server* running this module stays reachable by stock
clients: the classic algorithms remain in the list and the server holds classic host
keys, so stock OpenSSH 10.6p2 negotiates `mlkem768x25519-sha256` + `ssh-ed25519` and
connects. Measured, and still true.

The client side is a different problem. `programs.ssh` writes the same post-quantum
list into `/etc/ssh/ssh_config`, and that file is read by **every** ssh on the machine,
not only the fork. Stock OpenSSH validates algorithm names while it parses, before it
knows which host it is about to connect to, and it exits rather than skipping the line.

Against the `ssh_config` this module generates for a real host:

```
$ ssh -F ssh_config -o BatchMode=yes somehost true
ssh_config line 10: Bad key types '^ssh-mldsa44-ed25519@openssh.com,ssh-mldsa-44,…'.
ssh_config line 11: Bad key types '^ssh-mldsa44-ed25519@openssh.com,ssh-mldsa-44,…'.
Unsupported KEX algorithm "mlkem1024nistp384-sha384"
ssh_config line 12: Bad SSH2 KexAlgorithms '^mlkem768x25519-sha256,…'.
ssh_config: terminating, 3 bad configuration options
$ echo $?
255
```

Putting the options inside a `Host` block does not help. OpenSSH validates the value
when it parses the line, whether or not the block matches:

```
Host pq.internal
    HostKeyAlgorithms ^ssh-mldsa-44
    KexAlgorithms ^mlkem1024nistp384-sha384

$ ssh -F scoped.conf someotherhost true   # block does not match
exit 255
```

The `^` operator is not the problem. Stock 10.6p2 accepts `^` on all three options when
the names are ones it knows:

```
$ ssh -G -o 'KexAlgorithms=^curve25519-sha256' h
kexalgorithms curve25519-sha256,mlkem768x25519-sha256,sntrup761x25519-sha512,…
```

The names are the problem. `ssh -Q kex` and `ssh -Q HostKeyAlgorithms` on each build:

- stock 10.6p2 knows 16 KEX and 22 host key algorithms.
- the fork knows 51 KEX and 46 host key algorithms.
- every one of stock's 16 KEX names is in the fork, so KEX never breaks on a name.
- host key overlap is 20, and all 20 are classic: filtering the overlap for
  mldsa, falcon, mayo, slhdsa or mlkem returns nothing. The two builds share no
  post-quantum host key name.

The composite key is the clearest case, because both builds implement it and still
cannot speak to each other:

```
fork  ssh -Q HostKeyAlgorithms  ->  ssh-mldsa44-ed25519@openssh.com
stock ssh -Q HostKeyAlgorithms  ->  ssh-mldsa44-ed25519

fork  -o HostKeyAlgorithms=^ssh-mldsa44-ed25519            -> Bad key types
stock -o HostKeyAlgorithms=ssh-mldsa44-ed25519@openssh.com -> Bad key types

fork client -> stock sshd holding only a stock mldsa44-ed25519 host key:
  Unable to negotiate with 127.0.0.1 port 2710: no matching host key type found.
  Their offer: ssh-mldsa44-ed25519
```

Listing both names does not work either: the first one the peer does not recognise fails
the whole line.

KEX is better. `mlkem768x25519-sha256` and `mlkem768nistp256-sha256` are in both builds,
so a stock client still gets post-quantum KEX. `mlkem1024nistp384-sha384`, every
`*frodokem*`, `*bike*`, `*kyber*` and `x25519-ml-kem-512-sha256@openquantumsafe.org` name
is fork-only, and any one of them in `ssh_config` is enough to make stock ssh exit.

## Decision

Keep writing the full list, and make the fork the only OpenSSH client on a host that
enables this module.

`sshfs` is where that became a bug rather than a caveat. nixpkgs builds it with

```
wrapProgram $out/bin/sshfs --prefix PATH : "${openssh}/bin"
```

so the plain `sshfs` binary carries a hardcoded PATH entry to stock openssh. On a host
running this module, `sshfs` ran stock ssh against this module's own `sshd`:

```
$ sshfs -p 2721 user@host:/tmp mnt
read: Connection reset by peer
```

`oqs-sshfs` worked, because it pins the client with `-o ssh_command=`. The plain binary
was broken by stock ssh failing to parse `ssh_config`, exactly as above.

The overlay now rebinds sshfs-fuse's `openssh` argument (see `overlay.nix`), which fixes
the plain binary at its source and removes stock openssh from the system closure.
`pkgs.sshfs` is an alias of `pkgs.sshfs-fuse`, so the override carries through.
`checks.sshfs-plain-client` keeps it true.

## Consequences

- A host with `services.oqs-openssh.enable = true` must not depend on stock ssh being
  usable on that host. Anything that shells out to `ssh` gets the fork, or gets nothing.
- Stock clients connecting *to* such a host are fine. Stock clients running *on* it are
  not. That asymmetry is the point of this record. Measured against a live host running
  this module, a stock 10.6p2 client with its own defaults reaches it and negotiates
  `mlkem768x25519-sha256` + `ssh-ed25519`.
- A stock-compatible client config has to stay inside the intersection:
  `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `sntrup761x25519-sha512@openssh.com`
  for KEX, and no post-quantum host key at all. That is a weaker guarantee than the
  module exists to give, so it is not the default. `services.oqs-openssh.stockCompatibleClient`
  is the escape hatch, and `checks.stock-client-config` runs the intersection through
  stock 10.6p2's parser on every `nix flake check`.

## Correction, added 2026-12-01

The original version of this record named `services.oqs-openssh.kexAlgorithms = null` as
the escape hatch. It is not one, and it never was. With `kexAlgorithms = null` the module
still writes `PubkeyAcceptedKeyTypes` and `HostKeyAlgorithms`, and those two lines alone
are enough for stock ssh to exit:

```
$ ssh -F <ssh_config from kexAlgorithms = null> -G somehost; echo $?
ssh_config line 9: Bad key types '^ssh-mldsa44-ed25519@openssh.com,ssh-mldsa-44,…'.
ssh_config line 10: Bad key types '^ssh-mldsa44-ed25519@openssh.com,ssh-mldsa-44,…'.
ssh_config: terminating, 2 bad configuration options
255
```

`Match` blocks do not help either, and they are worth naming because they are the obvious
next thing to try. Stock validates the value when it parses the line, and a `Match` that
does not select the current host still gets parsed:

```
Match originalhost nonexistent.invalid
    HostKeyAlgorithms ^ssh-mldsa-44

$ ssh -F match2.conf -G host; echo $?
match2.conf line 2: Bad key types '^ssh-mldsa-44'.
match2.conf: terminating, 1 bad configuration options
255
```

The same file reads fine on the fork (exit 0). So the only way a host can carry both
binaries is a config file whose names both builds accept, everywhere, unconditionally —
which is what `stockCompatibleClient` writes.

One more measurement worth keeping: `ssh -G` output is not a safe thing to grep for
post-quantum names. Stock 10.6p2's own defaults include `ssh-mldsa44-ed25519`,
`ssh-mldsa44-ed25519-cert` and `~/.ssh/id_mldsa44_ed25519`, so a check that greps `-G`
output for `mldsa` fails on a correct file. `checks.stock-client-config` greps the
generated file instead.
- The fork's own compiled-in defaults contain none of its post-quantum signature
  algorithms: `ssh -G -F /dev/null` on the fork lists 18 host key algorithms, all
  classic. Writing `PubkeyAcceptedAlgorithms` is what makes a `ssh-falcon1024` user key
  offerable at all — without it the client logs `Skipping ssh-falcon1024 key …
  corresponding algorithm not in PubkeyAcceptedAlgorithms`. Verified with the module's
  `ssh_config`: `ssh -i falcon1024` and `ssh -i mldsa87` both authenticate, negotiating
  `mlkem768x25519-sha256` and `ssh-mldsa44-ed25519@openssh.com`.
