# gvfs corrupts the ssh store path it bakes for a long package name

Status: accepted 2026-12-16

## Context

ADR 0004 rebinds gvfs's sftp backend to the fork, because gvfs hardcodes the ssh path at
compile time rather than resolving it on a PATH:

```nix
patches = [ (replaceVars ./hardcode-ssh-path.patch {
  ssh_program = "${lib.getBin openssh}/bin/ssh";
}) ];
```

`checks.selection-package` rebinds gvfs to the *selection-built* fork, and it asserts the
baked path exists. With the selection package named `oqs-openssh-selected` it failed:

```
gvfs bakes an ssh path that does not exist:
  /nix/store/8jgrpizckl50cq95ysjf16y7kffrv6mq-oqs-openssh-selected-10.4-2026-08_p16-08_p1/bin/ssh
```

Right store hash, name with 7 characters duplicated inside it, path not in the store.
gvfsd-sftp would exec a file that is not there.

The substitution itself is fine. `replaceVars` emits the correct patch, and the patch the
derivation actually consumes is correct:

```
$ grep SSH_PROGRAM /nix/store/…-hardcode-ssh-path.patch
+    '-DSSH_PROGRAM="/nix/store/…-oqs-openssh-selected-10.4-2026-08_p1/bin/ssh"',
```

so is the patched `daemon/meson.build`, and so is the `ARGS` line in the generated
`build.ninja`. Compiling a mimic of `gvfsbackendsftp.c`'s argv table with those exact ARGS
produces the correct string. The mangling happens later, in the linked binary.

It is visible in the binary's string pool. gvfs's own argv literals come out truncated and
overlapping, in every build including the known-good stock one:

```
'-oForwardX11 no'
'-oForwardAgent n-oPermitLocalCom-oClearAllForwarForwardings yes'
'-oNoHostAuthenticationForLocalho-oControlMaster'
```

That is suffix merging in the mergeable `.rodata` string section. The baked ssh path is
caught in the same merge, and whether it survives depends on how long it is relative to the
strings merged with it.

Ruled out, each by a build:

- fixup, strip and `patchelf --shrink-rpath`: `dontFixup` still produces the corrupt path.
- GCC constant merging: `-fno-merge-all-constants` and `-fno-toplevel-reorder` change
  nothing. `-fno-merge-strings` is not a gcc 16 option — meson aborts with
  `unrecognised command-line option '-fno-merge-strings'`.
- the linker: `ld` has no string-merging option to disable, and `-Wl,--unique` fails the
  gvfs build outright.

What does decide it is the length of the whole store name. Fifteen names, one gvfs build
each, each compared against the path that package actually lives at:

| characters | package name | baked path |
|---|---|---|
| 27 | `oqs-openssh-10.4-2026-08_p1` | **exact** |
| 28 | `oqs-openssh--10.4-2026-08_p1` | **exact** |
| 29 | `oqs-openssh-a-10.4-2026-08_p1` | `…-08_p1/bin/ss-oForwardX11 no` |
| 31 | `oqs-openssh-abc-10.4-2026-08_p1` | `…-08_p1/bin/-oForwardX11 no` |
| 31 | `oqs-openssh-sel-10.4-2026-08_p1` | `…-08_p1/bin/-oForwardX11 no` |
| 31 | `oqs-openssh-gen-10.4-2026-08_p1` | `…-08_p1/bin/-oForwardX11 no` |
| 31 | `oqs-openssh-10.4-2026-08_p1-sel` | `…-08_p1-sel/bin/-oForwardX11 no` |
| 32 | `oqs-openssh-host-10.4-2026-08_p1` | `…-08_p1/bin-oForwardX11 no` |
| 33 | `oqs-openssh-local-10.4-2026-08_p1` | `…-08_p1/bi-oForwardX11 no` |
| 34 | `oqs-openssh-abcdef-10.4-2026-08_p1` | `…-08_p1/b-oForwardX11 no` |
| 34 | `oqs-openssh-custom-10.4-2026-08_p1` | `…-08_p1/b-oForwardX11 no` |
| 34 | `oqs-openssh-picked-10.4-2026-08_p1` | `…-08_p1/b-oForwardX11 no` |
| 36 | `oqs-openssh-selected-10.4-2026-08_p1` | `…-08_p16-08_p1/bin/ssh` |
| 36 | `oqs-openssh-abcdefgh-10.4-2026-08_p1` | `…-08_p16-08_p1/bin/ssh` |
| 36 | `oqs-openssh-aaaaaaaa-10.4-2026-08_p1` | `…-08_p16-08_p1/bin/ssh` |

Two shapes of damage — the tail of the name duplicated, or the string cut short so it runs
into the next argv literal — and one cause. Both leave a path that is not in the store.

The boundary in this build is between 28 and 29 characters. Nothing at 29 or above survives,
and the content of the name does not matter: `abcdefgh`, `aaaaaaaa` and `selected` all fail at
36, `sel`, `gen` and `abc` all fail at 31. Repeated characters are not the trigger.

Putting the selection marker in the version instead of the name does not dodge it either:
`oqs-openssh-10.4-2026-08_p1-sel` is 31 characters and truncates. The constraint is on the
whole store name, `pname-version`, which is what gvfs sees.

The table is reproducible. `scratch/gv-variants.nix` builds one gvfs per name shape and
exports a manifest of (name, wanted path, binary); `scratch/gv-scan.py` compares them:

```bash
nix build --impure -o scratch/var-manifest --expr \
  'let f = builtins.getFlake (builtins.toString ./.);
   in (import ./scratch/gv-variants.nix
        { pkgs = import f.inputs.nixpkgs { system = "x86_64-linux";
                                           overlays = [ f.overlays.default ]; };
        }).manifest'
nix run 'nixpkgs#python3' -- scratch/gv-scan.py scratch/var-manifest/manifest.tsv
```

The comparison is host-side on purpose. Doing it inside a builder is what made an earlier
attempt report nothing: a `grep` that matches nothing exits 1, `bash -e` kills the builder,
and the verdict is never written — which reads as "no output" rather than as "mangled".

## Decision

`oqs-openssh-with-selection` builds its package with `pname = "oqs-openssh"` and
`version = "10.4-2026-08_p1"` — identical to the shipped package. The name is a packaging
constraint, not a label to design freely.

`checks.selection-package` step 1 stops asserting on `pname` and asserts on the store path
instead: the selection-built package and the shipped package must be different store paths.

`overlay.nix` exposes `oqs-gvfsFor` and `sshfs-fuseFor`, both built from `prev.<name>`.
`modules/default.nix` rebinds through them. A host that set `algorithms` previously called
`.override` on the already-overridden `gvfs`, stacking two substitutions of the same
`@ssh_program@` patch.

## Consequences

- **The selection build is no longer identifiable by name.** `nix why-depends` and the store
  path distinguish it by hash, not by a readable `selected` marker. Both builds report the
  name `oqs-openssh-10.4-2026-08_p1`, which the check itself prints:

  ```
  $ cat $(nix build --impure --print-out-paths --no-link \
      --expr 'let f = builtins.getFlake (builtins.toString ./.);
              in f.checks.x86_64-linux.selection-package')/package
  package: /nix/store/v1jsk3jiha714hgfigy6pi5hkw13zjnb-oqs-openssh-10.4-2026-08_p1
  shipped: /nix/store/4ksjdf793y9wwlifd6hya7z0nqnq787j-oqs-openssh-10.4-2026-08_p1
  ```

  Same name, different hash. `selectionConfig` is a `let` binding inside `flake.nix` passed
  to the checks, not an exported `nixosConfiguration`, so only `check` and `stockClient` can
  be evaluated from the flake's outputs.
- **Any future rename of the fork is a correctness change, not a cosmetic one.** A longer
  pname or version silently produces a gvfs whose sftp backend points at a path that does
  not exist. `checks.selection-package` step 5d is what catches it, and it is the check to
  run after touching either name.
- **The constraint is gvfs-specific.** sshfs takes its ssh on a PATH, so its name length
  does not matter. Only compile-time baked paths are affected.
- **Do not "fix" this by patching gvfs.** The mangling is in the linker's string pool and
  there is no supported flag to disable it. Keeping the name short is cheaper than carrying
  a gvfs patch, and the check makes the constraint loud if someone forgets.
