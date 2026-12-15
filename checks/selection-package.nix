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
# proves four things about the *same* selection:
#
#   1. the package the module installs is the selection-built one, not the shipped one
#   2. the derived inventory contains the composite
#   3. the generated sshd_config offers the composite and asks for its host key
#   4. the built binary implements the composite, ssh-keygen can generate it, and sshd
#      accepts a config holding every host key the module asked for
#
# 4 is the point. 1-3 only prove the Nix is self-consistent; 4 proves the self-
# consistency reaches the C.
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

  # sshfs is enabled on selectionConfig so this can assert the wrapper is built from
  # cfg.package and not from pkgs.oqs-sshfs. sshfs shells out to ssh with a PATH of its
  # own, so programs.ssh.package does not reach it - see docs/adr/0004. A wrapper pinned
  # to the shipped fork would be a client that cannot parse the host key this host offers.
  #
  # Read out of the system's own systemPackages rather than by globbing /nix/store: the
  # default-selection oqs-sshfs is in the store too, and a glob picks an arbitrary one.

  lines = xs: builtins.concatStringsSep "\n" (map builtins.toString xs);

  # systemPackages holds derivations, not paths, so match on the derivation name and let
  # the shell interpolation resolve it to an output path.
  sshfsPackage = builtins.head (
    builtins.filter (p: (p.name or "") == "oqs-sshfs") selectionConfig.config.environment.systemPackages
  );

  # "type<TAB>bits<TAB>path" per line, so the check asks the package for each keygen
  # type directly instead of guessing it back out of the filename. The path is derived
  # from pathName (snake_case), the type is keygenType, and those two are not the same
  # string — which is exactly the thing that gets a host key silently skipped. Same
  # shape as hostKeysTsvText in flake.nix.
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

    # --- 1: the module installed the selection-built package ------------------------
    echo "package: ${pkg.pname}" > $out/package
    if [ "${pkg.pname}" != "oqs-openssh-selected" ]; then
      echo "expected the selection-built package, got ${pkg.pname}" >&2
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

    # ssh-keygen -t takes the keygen name. For a composite whose wire name carries the
    # ssh- prefix, the prefixed form is the one ssh-keygen accepts (the exception being
    # the upstream mldsa44-ed25519 composite, which needs the bare form).
    $KEYGEN -q -t ssh-rsa3072-falcon1024 -f keys/host_rsa3072_falcon1024 -N ""
    head -c 60 keys/host_rsa3072_falcon1024.pub > $out/generated-key.txt
    grep -q '^ssh-rsa3072-falcon1024 ' keys/host_rsa3072_falcon1024.pub

    # The shipped fork must NOT have it, or this check proves nothing: it would be
    # comparing a selection build against a build that already had the key.
    ${pkgs.oqs-openssh}/bin/ssh -Q key-sig | sort > $out/shipped-key-sig
    if grep -x 'ssh-rsa3072-falcon1024' $out/shipped-key-sig; then
      echo "the shipped fork already implements ssh-rsa3072-falcon1024 — this check is stale" >&2
      exit 1
    fi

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

    # The sshfs wrapper has to point at the selection-built fork, not the shipped one.
    # pkgs.oqs-sshfs is oqs-sshfsFor applied to the shipped build, so a module that still
    # used it would land here with the shipped store path.
    SSHFS=${sshfsPackage}
    grep -o 'ssh_command=[^ "]*' "$SSHFS/bin/oqs-sshfs" > $out/sshfs-ssh_command.txt
    grep -F "ssh_command=${pkg}/bin/ssh" "$SSHFS/bin/oqs-sshfs" > /dev/null

    # And sshd accepts a config that actually holds every one of them.
    sed "s#^HostKey /etc/ssh/#HostKey $PWD/keys/#" ${sshdConfig} > sshd_config
    ${pkg}/bin/sshd -t -f sshd_config

    echo ok > $out/ok
  ''
