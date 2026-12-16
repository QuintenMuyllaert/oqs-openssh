# A non-default selection changes the package, and the binary implements what the
# config offers.
#
# Wired into the flake as checks.selection-package.
#
#   nix build .#checks.x86_64-linux.selection-package
#
# The case is the one that bit freedom: sshd_config named ssh-rsa3072-falcon1024, the
# build did not have that key type, and sshd dropped the line without saying so. Here
# the selection asks for that composite, the module builds a fork from it, and the check
# proves five things about the *same* selection:
#
#   1. the package the module installs is the selection-built one, not the shipped one
#   2. the derived inventory contains the composite
#   3. the generated sshd_config offers the composite and asks for its host key
#   4. the built binary implements the composite, ssh-keygen can generate it, and sshd
#      accepts a config holding every host key the module asked for
#   5. every other ssh on the host moved with the selection — the oqs-sshfs wrapper and
#      gvfs's baked SSH_PROGRAM both point at the selection-built package, and the
#      shipped fork demonstrably cannot read this selection's ssh_config
#
# 4 is the point of 1-3: they only prove the Nix is self-consistent, 4 proves the
# self-consistency reaches the C. 5 is the same bug one level out.
#
# selectionConfig is a nixosSystem built in flake.nix with the non-default selection —
# nixosSystem is on nixpkgs.lib, not on legacyPackages.lib, so it has to be built there.
{
  pkgs,
  selectionConfig,
}:
let
  cfg = selectionConfig.config.services.oqs-openssh;
  pkg = cfg.package;
  sshdConfig = selectionConfig.config.environment.etc."ssh/sshd_config".source;
  sshConfig = selectionConfig.config.environment.etc."ssh/ssh_config".source;

  lines = xs: builtins.concatStringsSep "\n" (map builtins.toString xs);

  # systemPackages holds derivations, not paths, so match on the derivation name and let
  # the shell interpolation resolve it to an output path. Globbing /nix/store instead
  # finds the default-selection oqs-sshfs too and picks an arbitrary one.
  findPackage =
    name:
    builtins.head (
      builtins.filter (p: (p.name or "") == name) selectionConfig.config.environment.systemPackages
    );

  sshfsPackage = findPackage "oqs-sshfs";

  # gvfs is not in systemPackages here. Read the rebinding the module installed, out of
  # the system's own package set.
  gvfsPackage = selectionConfig.pkgs.gvfs;

  # "type<TAB>bits<TAB>path" per line, so the check asks the package for each keygen
  # type directly instead of guessing it back out of the filename. The path is derived
  # from pathName (snake_case), the type is keygenType, and those two are not the same
  # string — which is exactly the thing that gets a host key silently skipped. Same
  # shape as hostKeysTsvText in flake.nix.
  #
  # The trailing newline is not cosmetic: concatStringsSep does not add one, and a
  # `while read` loop silently drops an unterminated final line. Without it this check
  # generates 27 of 28 keys and reports a count that looks like a package bug.
  hostKeysTsv =
    builtins.concatStringsSep "\n" (
      map (k: "${k.type}\t${toString (k.bits or 0)}\t${k.path}") cfg.hostKeys
    )
    + "\n";
in
pkgs.runCommand "oqs-check-selection-package"
  {
    buildInputs = [ pkg ];
  }
  ''
    set -e
    mkdir -p $out keys
    SSH=${pkg}/bin/ssh
    KEYGEN=${pkg}/bin/ssh-keygen
    SHIPPED=${pkgs.oqs-openssh}/bin/ssh

    # --- 1: the module installed the selection-built package ------------------------
    #
    # Compared by store path, not by pname. The selection build deliberately shares
    # pname and version with the shipped package, because gvfs corrupts the -DSSH_PROGRAM
    # path it bakes for any openssh whose store name is longer than "oqs-openssh-<ver>"
    # (ADR 0008). The store paths still differ, and that is what proves the module built a
    # package from this selection rather than installing the shipped one.
    echo "package: ${pkg}" > $out/package
    echo "shipped: ${pkgs.oqs-openssh}" >> $out/package
    if [ "${pkg}" = "${pkgs.oqs-openssh}" ]; then
      echo "the selection-built package and the shipped package are the same store path" >&2
      echo "  a changed algorithms selection has to change services.oqs-openssh.package," >&2
      echo "  or the config names key types the build does not have" >&2
      exit 1
    fi
    echo "selection computed key types: ${toString cfg.algo.keyTypes}" > $out/key-types

    # --- 2: the derived inventory contains the composite ----------------------------
    cat > $out/inventory-key-sig <<EOF
    ${lines cfg.algo.signatureAlgorithms}
    EOF
    grep -x 'ssh-rsa3072-falcon1024' $out/inventory-key-sig > $out/inventory-has-composite.txt

    # --- 3: the generated sshd_config offers it and asks for the host key ----------
    cp ${sshdConfig} $out/sshd_config
    grep '^HostKeyAlgorithms \^ssh-mldsa-87' $out/sshd_config
    grep 'ssh-rsa3072-falcon1024' $out/sshd_config > $out/hostkeyalgorithms.txt
    grep '^HostKey /etc/ssh/ssh_host_rsa3072_falcon1024_key$' $out/sshd_config > $out/hostkey-line.txt

    # --- 4: the binary implements it, and keygen can make it -----------------------
    $SSH -Q key-sig | sort > $out/binary-key-sig
    grep -x 'ssh-rsa3072-falcon1024' $out/binary-key-sig > $out/implemented.txt

    # The shipped fork must NOT have it, or this check proves nothing: it would be
    # comparing a selection build against a build that already had the key.
    $SHIPPED -Q key-sig | sort > $out/shipped-key-sig
    if grep -x 'ssh-rsa3072-falcon1024' $out/shipped-key-sig; then
      echo "the shipped fork already implements ssh-rsa3072-falcon1024 — this check is stale" >&2
      exit 1
    fi

    # ssh-keygen -t takes the keygen name. For a composite whose wire name carries the
    # ssh- prefix, the prefixed form is the one ssh-keygen accepts (the exception being
    # the upstream mldsa44-ed25519 composite, which needs the bare form).
    $KEYGEN -q -t ssh-rsa3072-falcon1024 -f keys/host_rsa3072_falcon1024 -N ""
    head -c 60 keys/host_rsa3072_falcon1024.pub > $out/generated-key.txt
    grep -q '^ssh-rsa3072-falcon1024 ' keys/host_rsa3072_falcon1024.pub

    # Every host key the module asks sshd to load has to be a key type the package can
    # actually generate. Tested by generating it, not by matching names against a list:
    # the keygen name and the wire name are different strings (mldsa44-ed25519 vs
    # ssh-mldsa44-ed25519@openssh.com, ed25519 vs ssh-ed25519), so a check that greps
    # one list for the other fails on a correct package. This is the general form of the
    # freedom bug: a HostKey line naming a type the build does not have.
    fail=0
    n=0
    : > $out/keygen-errors.txt
    while IFS='	' read -r type bits path; do
      [ -n "$type" ] || continue
      name=$(basename "$path")
      if [ "$bits" != "0" ]; then
        if ! $KEYGEN -q -t "$type" -b "$bits" -f "keys/$name" -N "" 2>> $out/keygen-errors.txt; then
          echo "sshd_config asks for a host key type the package cannot generate: $type" >&2
          fail=1
          continue
        fi
      else
        if ! $KEYGEN -q -t "$type" -f "keys/$name" -N "" 2>> $out/keygen-errors.txt; then
          echo "sshd_config asks for a host key type the package cannot generate: $type" >&2
          fail=1
          continue
        fi
      fi
      # sshd refuses a world-readable private key. checks.sshd-config does the same
      # chmod for the same reason.
      chmod 600 "keys/$name"
      n=$((n+1))
    done < ${pkgs.writeText "host-keys.tsv" hostKeysTsv}
    echo "host keys generated: $n" > $out/host-key-count

    # 25 post-quantum keys, plus the composite this selection adds, plus ed25519 and
    # rsa: 28. The shipped default is 27.
    if [ "$n" -lt 28 ]; then
      echo "expected at least 28 host keys, generated $n" >&2
      exit 1
    fi
    [ "$fail" = 0 ] || exit 1

    # And sshd accepts a config that actually holds every one of them.
    sed "s#^HostKey /etc/ssh/#HostKey $PWD/keys/#" ${sshdConfig} > sshd_config
    ${pkg}/bin/sshd -t -f sshd_config

    # --- 5: the rest of the host's ssh moved with the selection --------------------
    #
    # The generated ssh_config Includes systemd's drop-in by absolute store path, and
    # ssh checks the owner of every file it reads: inside the build sandbox that file is
    # owned by neither the build user nor a uid ssh accepts, so ssh dies with "Bad owner
    # or permissions" before it looks at an algorithm line. Drop only the Include, and
    # assert there was one to drop. Same trick as checks.stock-client-config.
    grep -v '^Include ' ${sshConfig} > ssh_config
    grep -c '^Include ' ${sshConfig} > /dev/null

    # 5a. The shipped fork cannot read this selection's ssh_config, and that is the
    # reason the module rebinds gvfs and sshfs-fuse to cfg.package. ssh validates
    # HostKeyAlgorithms against the key types it was compiled with, so a fork build that
    # lacks ssh-rsa3072-falcon1024 exits 255 on a config that names it — the same failure
    # stock OpenSSH has (ADR 0003), reached from the other direction: not fork versus
    # stock, but any two fork builds with different algorithm sets on one machine.
    #
    # Asserting the failure is what makes the rebind load-bearing. Delete the module's
    # nixpkgs.overlays block and this check fails instead of quietly passing.
    if $SHIPPED -F ssh_config -o BatchMode=yes -G somehost > $out/shipped-on-selection.txt 2>&1; then
      echo "the shipped fork now parses a selection-built ssh_config — the module's" >&2
      echo "  gvfs/sshfs rebind is no longer needed and this check needs rewriting" >&2
      exit 1
    fi
    grep -E 'Bad key types' $out/shipped-on-selection.txt > $out/shipped-refuses.txt

    # 5b. The selection-built fork reads it fine, and leads where the selection says.
    # -G prints the resolved value, so the `^` is gone by then: the line is
    # `hostkeyalgorithms ssh-mldsa-87,…`, not `^ssh-mldsa-87`. Grepping for the caret
    # fails on a correct config.
    $SSH -F ssh_config -o BatchMode=yes -G somehost > $out/selected-client.txt
    grep '^hostkeyalgorithms ssh-mldsa-87,' $out/selected-client.txt > $out/selected-client-head.txt

    # 5c. oqs-sshfs: the wrapper is built from cfg.package, not from pkgs.oqs-sshfs
    # (which is oqs-sshfsFor applied to the shipped build).
    SSHFS=${sshfsPackage}
    grep -o 'ssh_command=[^ "]*' "$SSHFS/bin/oqs-sshfs" > $out/sshfs-ssh_command.txt
    grep -F "ssh_command=${pkg}/bin/ssh" "$SSHFS/bin/oqs-sshfs" > /dev/null

    # 5d. gvfs bakes -DSSH_PROGRAM into libexec/.gvfsd-sftp-wrapped at compile time, so
    # no PATH entry and no programs.ssh.package setting can redirect it (ADR 0004). The
    # module's overlay rebind has to reach it.
    GVFS=${gvfsPackage}
    # `|| true` is not decoration: this builder runs under set -e, and a grep that matches
    # nothing exits 1 and kills it before the comparison below can say what went wrong. A
    # mangled name can bake a path so badly cut that no fragment matches this pattern at
    # all, so "no match" is a real outcome to report, not an error to crash on.
    grep -aoE '/nix/store/[a-z0-9]+-oqs-openssh[a-z0-9._-]*/bin/ssh' \
      "$GVFS/libexec/.gvfsd-sftp-wrapped" | sort -u > $out/gvfs-ssh_program.txt || true
    printf '%s\n' "${pkg}/bin/ssh" > $out/gvfs-ssh_program-expected.txt

    # The baked path has to be the fork's own path, byte for byte. It is a NUL-terminated
    # string in the binary, so compare whole fragments rather than substrings: a path that
    # the linker truncated into the next argv literal still contains the prefix.
    if ! cmp -s $out/gvfs-ssh_program.txt $out/gvfs-ssh_program-expected.txt; then
      echo "gvfs's baked ssh path is not the selection-built package's own path" >&2
      echo "  expected: ${pkg}/bin/ssh" >&2
      echo "  baked:    $(tr '\n' ' ' < $out/gvfs-ssh_program.txt)" >&2
      echo "  see docs/adr/0008: the path is corrupted in the compiled binary when the" >&2
      echo "  package's store name is longer than the shipped one" >&2
      exit 1
    fi

    # And the path baked into it has to exist. gvfs's patch is substituted by package
    # name, and a name that does not match the output path leaves a path in the binary
    # that resolves to nothing: gvfsd-sftp then fails with no useful message. This is not
    # hypothetical — a selection-built package named oqs-openssh-selected baked
    # .../oqs-openssh-selected-10.4-2026-08_p16-08_p1/bin/ssh, which is not in the store.
    while read -r baked; do
      if [ ! -x "$baked" ]; then
        echo "gvfs bakes an ssh path that does not exist: $baked" >&2
        exit 1
      fi
    done < $out/gvfs-ssh_program.txt

    echo ok > $out/ok
  ''
