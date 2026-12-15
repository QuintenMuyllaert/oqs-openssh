# The selection reproduces the shipped build, and the shipped build reproduces it.
#
# Wired into the flake as checks.selection. It builds the fork twice: once from the
# fork's own pre-generated C (pkgs.oqs-openssh) and once from the generate.yml that
# lib/selection.nix renders out of lib/default-selection.nix. Then it compares what the
# two binaries say they implement.
#
# That is the claim this repo now rests on. Before lib/selection.nix the two sides were
# kept in sync by hand — scratch/generate.yml said what the binary implements,
# lib/algorithms.nix said what the config offers — and nothing checked they agreed. The
# composite host key on freedom was configured but never generated: sshd offered a key
# type the build did not have, and said nothing about it.
#
#   nix build .#checks.x86_64-linux.selection
#
# Three things are asserted, in increasing strength:
#
#   1. every name the selection proposes is a name the shipped fork implements
#   2. every post-quantum name the shipped fork implements is a name the selection
#      proposes (so the selection is not merely a subset)
#   3. a fork built *from* the selection implements exactly the same set of algorithms
#      as the shipped fork
#
# 3 is the expensive one and the one worth the build.
#
# Sets, not orders. Neither `-Q kex` nor `-Q key-sig` is a proposal order: kex.c sorts
# the KEX list before printing it, and sshkey_alg_list walks keyimpls[], whose order is
# the order the generate.yml blocks were written in. The fork's own generate.yml lists
# signatures family-first (falcon, slh_dsa, ml_dsa, mayo); a selection that orders them
# by NIST category produces the same keyimpls set in a different order. The order that
# decides negotiation is the one written into sshd_config and ssh_config with `^`, and
# that is checks.priority-order and checks.pq-at-the-head.
{
  pkgs,
  system ? builtins.currentSystem,
}:
let
  select = import ../lib/selection.nix { };

  # The default selection, i.e. the one the module uses when nobody sets algorithms.
  s = select { };

  shipped = pkgs.oqs-openssh;
  fromSelection = pkgs.oqs-openssh-with-selection { };

  lines = xs: builtins.concatStringsSep "\n" (map builtins.toString xs);
in
pkgs.runCommand "oqs-check-selection"
  {
    buildInputs = [ shipped ];
  }
  ''
    set -e
    mkdir -p $out
    fail=0

    SHIPPED=${shipped}/bin/ssh
    SELECTED=${fromSelection}/bin/ssh

    # --- 1 and 2: the selection and the shipped binary cover each other -------------
    $SHIPPED -Q kex | sort > $out/shipped-kex
    $SHIPPED -Q key-sig | sort > $out/shipped-key-sig

    # Classic KEX and classic host keys are OpenSSH's own, not the selection's job.
    grep -vE '^(curve25519|ecdh-sha2|diffie-hellman)' $out/shipped-kex | sort > $out/shipped-kex-pq
    # Cert variants are excluded: -Q key-sig lists ssh-mldsa44-ed25519-cert-v01@openssh.com
    # as its own entry, and the inventory names the key, not its certificate form.
    grep -E 'mldsa|mlkem|falcon|slhdsa|mayo' $out/shipped-key-sig | grep -v -- '-cert-' | sort > $out/shipped-key-sig-pq

    cat > $out/selection-kex <<EOF
    ${lines s.kexPostQuantum}
    EOF
    cat > $out/selection-sig <<EOF
    ${lines s.signatureAlgorithms}
    EOF
    sort $out/selection-kex -o $out/selection-kex
    sort $out/selection-sig -o $out/selection-sig

    echo "selection post-quantum KEX: $(wc -l < $out/selection-kex)" > $out/counts
    echo "shipped post-quantum KEX:   $(wc -l < $out/shipped-kex-pq)" >> $out/counts
    echo "selection host keys:        $(wc -l < $out/selection-sig)" >> $out/counts
    echo "shipped post-quantum keys:  $(wc -l < $out/shipped-key-sig-pq)" >> $out/counts
    cat $out/counts

    # A name in the selection that the fork does not implement becomes a HostKeyAlgorithms
    # entry sshd silently drops, or a KexAlgorithms entry that never matches.
    missing_kex=$(comm -13 $out/selection-kex $out/shipped-kex-pq)
    if [ -n "$missing_kex" ]; then
      echo "the selection proposes KEX the shipped fork does not implement:" >&2
      echo "$missing_kex" >&2
      fail=1
    fi

    missing_sig=$(comm -13 $out/selection-sig $out/shipped-key-sig-pq)
    if [ -n "$missing_sig" ]; then
      echo "the selection proposes host keys the shipped fork does not implement:" >&2
      echo "$missing_sig" >&2
      fail=1
    fi

    extra_kex=$(comm -23 $out/selection-kex $out/shipped-kex-pq)
    if [ -n "$extra_kex" ]; then
      echo "the shipped fork implements KEX the selection does not propose:" >&2
      echo "$extra_kex" >&2
      fail=1
    fi

    extra_sig=$(comm -23 $out/selection-sig $out/shipped-key-sig-pq)
    if [ -n "$extra_sig" ]; then
      echo "the shipped fork implements host keys the selection does not propose:" >&2
      echo "$extra_sig" >&2
      fail=1
    fi

    # --- 3: a fork generated from the selection is the shipped fork -----------------
    # Sorted, and that is not a weakening: neither -Q output is a proposal order.
    # kex.c sorts the KEX list before printing it, and sshkey_alg_list walks
    # keyimpls[], whose order is the order the generate.yml blocks were written in —
    # the fork's own family order, not a security order. Neither is the order ssh
    # negotiates in.
    #
    # The order that does decide negotiation is the one written into sshd_config and
    # ssh_config with `^`, and that is checks.priority-order and checks.pq-at-the-head.
    # What this check is for is the set: the selection must make a binary that
    # implements exactly what the shipped one implements.
    $SELECTED -Q kex | sort > $out/selected-kex
    $SELECTED -Q key-sig | sort > $out/selected-key-sig

    if ! diff -u $out/shipped-kex $out/selected-kex > $out/kex-build.diff; then
      echo "a fork built from the selection implements a different KEX set:" >&2
      cat $out/kex-build.diff >&2
      fail=1
    fi
    if ! diff -u $out/shipped-key-sig $out/selected-key-sig > $out/sig-build.diff; then
      echo "a fork built from the selection implements a different host key set:" >&2
      cat $out/sig-build.diff >&2
      fail=1
    fi

    # ssh -V has to be the same string, or the selection build is a different fork
    # version and the comparison above is comparing two different baselines.
    sv=$($SELECTED -V 2>&1)
    sv2=$($SHIPPED -V 2>&1)
    if [ "$sv" != "$sv2" ]; then
      echo "selection build reports a different version:" >&2
      echo "  selection: $sv" >&2
      echo "  shipped:   $sv2" >&2
      fail=1
    fi
    echo "$sv" > $out/version

    # The key-type count the selection computed at eval time is recorded so a failure
    # names the number it thought it was under.
    echo "selection computed key types: ${toString s.keyTypes}" > $out/key-types

    [ "$fail" = 0 ] || exit 1
    echo ok > $out/ok
  ''
