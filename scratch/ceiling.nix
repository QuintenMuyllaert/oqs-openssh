# Key-type ceiling test. Builds the fork against a given generate.yml, using the
# already-unpacked fork source in the store so there is no network fetch.
#
# ssh-keyscan.c gives each key type a bit in a mask:
#     #define KT_X ((uint64_t)1<<N)
# The generator starts N at 6 and adds one per enabled key type, pure and composite; the
# classic types are hardcoded at shifts 0 to 5, so the fragment starts at 7. The mask is
# a uint64_t but the switch is on `int c_keytype`, so each case label is 1<<N converted
# to int. Measured on this toolchain: 1<<31 is INT_MIN (distinct, no collision), 1<<32
# and 1<<33 are both 0. The first collision is at 32, so the last usable shift is 32 and
# the ceiling is 26 key types, not 64 and not 24.
#
# Every step, measured:
#   nix build -f scratch/ceiling.nix --arg yml ./scratch/generate.yml  builds  (24 key types, shift 30)
#   nix build -f scratch/ceiling.nix --arg yml ./scratch/ceiling-25.yml       builds  (25, shift 31, -Woverflow)
#   nix build -f scratch/ceiling.nix --arg yml ./scratch/ceiling-26.yml       builds  (26, shift 32, -Woverflow)
#   nix build -f scratch/ceiling.nix --arg yml ./scratch/ceiling-27.yml       fails   (27, shift 33, 1 duplicate case)
#   nix build -f scratch/ceiling.nix --arg yml ./scratch/generate-all.yml     fails   (513, 487 duplicate cases)
#
# The failure is in ssh-keyscan.c, not in the YAML:
#   ssh-keyscan.c:415:9: error: duplicate case value
#   ssh-keyscan.c:381:9: warning: overflow in conversion from 'long unsigned int' to
#     'int' changes value from '4294967296' to '0' [-Woverflow]
#
# The exact-count fixtures come from scratch/ceiling-exact.py, which adds level-5
# signatures with no composites so the key-type count lands on a chosen number. Level 5
# matters: ssh-rsa.c's list_l1_rsa_hybrids.fragment closes its `if (` paren only when the
# last enabled signature overall has an RSA hybrid, so a level-1 sig with an empty
# mix_with makes ssh-rsa.c fail with "expected expression before 'return'" before
# ssh-keyscan.c is reached. That is a second fork bug, found while building this one;
# scratch/rsa-bug.py reproduces it.
args@{ yml }:
let
  pkgs = import (builtins.getFlake "flake:nixpkgs") { system = "x86_64-linux"; };

  # The unpacked fork tarball nixpkgs' fetchFromGitHub already produced.
  src = /nix/store/gr7hwchggfmj47vjma54vqijpbhvp2nm-source;

  base = pkgs.callPackage (import (pkgs.path + /pkgs/tools/networking/openssh/common.nix) {
    pname = "oqs-ceiling";
    version = "10.4-2026-08_p1";
    inherit src;
    extraConfigureFlags = [
      "--with-liboqs-dir=${
        pkgs.symlinkJoin {
          name = "liboqs-merged";
          paths = [
            pkgs.liboqs
            pkgs.liboqs.dev
          ];
        }
      }"
    ];
    extraMeta = {
      description = "Key-type ceiling test build";
      homepage = "https://github.com/open-quantum-safe/openssh";
      license = pkgs.lib.licenses.bsd3;
      sourceProvenance = [ pkgs.lib.sourceTypes.binaryNativeCode ];
      platforms = pkgs.lib.platforms.linux;
    };
  }) { etcDir = "/etc/ssh"; };

  generated = base.overrideAttrs (
    f: p: {
      nativeBuildInputs = p.nativeBuildInputs ++ [
        (pkgs.python314.withPackages (ps: [
          ps.jinja2
          ps.pyyaml
        ]))
      ];
      postPatch = (p.postPatch or "") + ''
        cp ${yml} oqs-template/generate.yml
        python3 oqs-template/generate.py
      '';
    }
  );
in
# -Wno-implicit-function-declaration is load-bearing: gcc 16 makes these errors and
# the fork's ssh-oqs.c additions trip it. See AGENTS.md.
generated.overrideAttrs (
  f: p: {
    NIX_CFLAGS_COMPILE = (p.NIX_CFLAGS_COMPILE or "") + " -Wno-implicit-function-declaration";
  }
)
