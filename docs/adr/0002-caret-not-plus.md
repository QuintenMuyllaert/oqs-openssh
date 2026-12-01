# Post-quantum preference uses `^`, not `+`

Status: accepted 2026-12-01

## Context

The obvious way to add algorithms to OpenSSH without breaking anything is the `+` prefix, which appends to the compiled-in defaults:

```
PubkeyAcceptedAlgorithms +ssh-falcon512,ssh-mldsa-44
```

That is what the first version of this module did, on both `services.openssh.settings` and `programs.ssh`. It looks correct, `sshd -t` accepts it, and the server advertises the post-quantum algorithms in `server-sig-algs`. Every connection still negotiated `ssh-ed25519`.

The reason is in `match.c`:

```c
match_list(const char *client, const char *server, u_int *next)
{
        /* outer loop: the CLIENT's proposal */
        for ((p = strsep(&cp, SEP)), i=0; p && *p != '\0'; ...)
                /* inner loop: search the SERVER's */
                for (j = 0; j < nproposals; j++)
                        if (strcmp(p, sproposals[j]) == 0)
                                return xstrdup(p);
}
```

OpenSSH picks the first algorithm **the client proposed** that the server also offers. `kex.c:909` calls it as `match_list(client, server, NULL)` for host keys, and the same shape decides KEX. So a server cannot enforce its own preference — order in `sshd_config` only matters for peers that propose nothing specific. What a server controls is *membership*.

`+` appends, so OpenSSH's classic defaults stay at the head of the client's list, and the client's own head wins. Measured against a server holding both an `ssh-ed25519` and an `ssh-mldsa-44` host key:

```
-o HostKeyAlgorithms=+ssh-mldsa-44   ->  kex: host key algorithm: ssh-ed25519
-o HostKeyAlgorithms=^ssh-mldsa-44   ->  kex: host key algorithm: ssh-mldsa-44
```

`ssh_config.5` on HostKeyAlgorithms:

> If the specified list begins with a `+` character, then the specified signature algorithms will be appended to the default set instead of replacing them. … If the specified list begins with a `^` character, then the specified signature algorithms will be placed at the head of the default set.

## Decision

Use `^` on both sides, with the full post-quantum list at the head.

`sshd -G` on the generated config expands to 43 host key algorithms: the 25 post-quantum ones first, then OpenSSH's 18 defaults including certificates and `sk-*` security keys. A bare list would drop those 18.

## Consequences

- The client side is where `^` actually buys post-quantum. On the server it is advisory.
- A client that is not running this fork still negotiates successfully, because the classic algorithms remain in the list and the server holds classic host keys. Verified with stock OpenSSH 10.6p2 against this module's server: `mlkem768x25519-sha256` + `ssh-ed25519`, connection succeeded. Stock 10.6 already ships `mlkem768x25519-sha256` and `mldsa44-ed25519`, so even a stock client gets post-quantum KEX.
- `classicFallback = false` switches to a bare list. That is a post-quantum-only server, and a stock client then fails with `kex: host key algorithm: (no match)` before authentication. Measured.
- `services.openssh.settings.KexAlgorithms` is typed `null or (list of string)`, so `^` goes on the first element rather than on a joined string. `PubkeyAcceptedAlgorithms` and `HostKeyAlgorithms` are freeform and take a plain string.
