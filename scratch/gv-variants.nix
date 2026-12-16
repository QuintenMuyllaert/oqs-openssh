# One experiment, two hypotheses, against the real selection-built fork.
#
# checks.selection-package fails at its last step: gvfs bakes -DSSH_PROGRAM into
# libexec/.gvfsd-sftp-wrapped at compile time, and for the selection-built fork the baked
# path is not the path that package lives at — 7 characters are duplicated inside it, so
# gvfsd-sftp would exec a path that is not in the store. The patched daemon/meson.build and
# the generated build.ninja both carry the correct path, so the mangling happens in the C
# build.
#
# Hypothesis A: it depends on the shape of the openssh package name, so the fix is to name
#   the selection-built fork in a shape that survives it.
# Hypothesis B: it is the linker merging the mergeable .rodata string pool, so the fix is a
#   linker flag that stops that merging, whatever the name.
#
# `manifest` covers all 12 name shapes in one build. The three linker variants are separate
# attributes, because an unsupported linker flag fails its own build and must not take the
# name sweep down with it. scratch/gv-scan.py does the comparison host-side: a grep that
# matches nothing inside a builder exits 1, and bash -e kills the builder before it can
# write a verdict — which is what made the earlier sweeps report nothing.
{ pkgs }:
let
  selection = {
    kex = [ "ml_kem_768" ];
    sig = [
      "ml_dsa_87"
      "slh_dsa_pure_sha2_256f"
      {
        name = "falcon_1024";
        mix = [
          "ecdsa_nistp521"
          "rsa3072"
        ];
      }
      "mayo_5"
      "ml_dsa_65"
      "mayo_3"
      "ml_dsa_44"
      "slh_dsa_pure_sha2_128f"
      "falcon_512"
      "mayo_2"
    ];
  };

  fork = pkgs.oqs-openssh-with-selection selection;

  gvfsWith =
    attrs:
    (pkgs.oqs-gvfsFor fork).overrideAttrs (
      f: p:
      {
        outputs = [
          "out"
        ];
        separateDebugInfo = false;
      }
      // attrs
    );

  # Hypothesis B, against the real fork.
  ldVariants = {
    ld-baseline = gvfsWith { };
    ld-unique = gvfsWith {
      NIX_LDFLAGS = "-Wl,--unique";
    };
    ld-unique-rodata = gvfsWith {
      NIX_LDFLAGS = "-Wl,--unique=.rodata.str1.1";
    };
  };

  # Hypothesis A: a stand-in fork per name shape.
  fakeFor =
    name:
    pkgs.stdenv.mkDerivation {
      inherit name;
      src = pkgs.writeText "x" "x";
      phases = [
        "installPhase"
      ];
      installPhase = ''
        mkdir -p $out/bin
        cp ${pkgs.openssh}/bin/ssh $out/bin/ssh
      '';
    };

  shapes = [
    # controls
    "oqs-openssh-10.4-2026-08_p1" # shipped shape: known to bake correctly
    "oqs-openssh-selected-10.4-2026-08_p1" # current shape: known to mangle
    # length ladder: same prefix, padding grows
    "oqs-openssh-a-10.4-2026-08_p1"
    "oqs-openssh-abc-10.4-2026-08_p1"
    "oqs-openssh-abcdef-10.4-2026-08_p1"
    "oqs-openssh-abcdefgh-10.4-2026-08_p1"
    # same length as the shipped name, and the marker after the version instead of before
    "oqs-openssh--10.4-2026-08_p1"
    "oqs-openssh-10.4-2026-08_p1-sel"
    # a name ending in a run of one character, to test whether repetition is the trigger
    "oqs-openssh-aaaaaaaa-10.4-2026-08_p1"
    # candidate replacement names for the selection build
    "oqs-openssh-sel-10.4-2026-08_p1"
    "oqs-openssh-custom-10.4-2026-08_p1"
    "oqs-openssh-picked-10.4-2026-08_p1"
    "oqs-openssh-host-10.4-2026-08_p1"
    "oqs-openssh-gen-10.4-2026-08_p1"
    "oqs-openssh-local-10.4-2026-08_p1"
  ];

  rows = map (
    n:
    let
      gvfs =
        (pkgs.gvfs.override {
          openssh = fakeFor n;
        }).overrideAttrs
          (
            f: p: {
              outputs = [
                "out"
              ];
              separateDebugInfo = false;
            }
          );
    in
    "${n}\t${fakeFor n}/bin/ssh\t${gvfs}/libexec/.gvfsd-sftp-wrapped"
  ) shapes;
in
ldVariants
// {
  manifest =
    pkgs.runCommand "gv-manifest"
      {
        # A list in a derivation attribute is space-joined on the way into the builder,
        # which flattens the table into one line. Join it in Nix.
        rowsText = builtins.concatStringsSep "\n" rows;
        wantFork = "${fork}/bin/ssh";
      }
      ''
        mkdir -p $out
        printf '%s\n' "$rowsText" > $out/manifest.tsv
        printf '%s\n' "$wantFork" > $out/want-fork.txt
      '';
}
