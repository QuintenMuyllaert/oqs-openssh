# Key-type ceiling test. Builds the fork with a given generate.yml against the
# already-unpacked fork source in the store, so no network.
#
# ssh-keyscan.c assigns each key type a bit in a uint64_t mask:
#     #define KT_X ((uint64_t)1<<N)
# The generator starts N at 6 and adds one per key type (pure + composite). A shift
# past 63 is undefined, the mask wraps, and two key types get the same value, which
# gcc rejects as "duplicate case value". So the ceiling is 6 + key_types <= 63.
#
#   nix build --file scratch/ceiling.nix 'generateYml=scratch/generate-pure31.yml'
let
  pkgs = import (builtins.getFlake "flake:nixpkgs") { system = "x86_64-linux"; };

  # The unpacked fork tarball nixpkgs' fetchFromGitHub already produced.
  src = /nix/store/gr7hwchggfmj47vjma54vqijpbhvp2nm-source;

  build = yml:
    let
      base = pkgs.callPackage (import (pkgs.path + /pkgs/tools/networking/openssh/common.nix) {
        pname = "oqs-ceiling";
        version = "10.4-2026-08_p1";
        inherit src;
        extraConfigureFlags = [
          "--with-liboqs-dir=${pkgs.symlinkJoin {
            name = "liboqs-merged";
            paths = [ pkgs.liboqs pkgs.liboqs.dev ];
          }}"
        ];
        extraMeta = {
          description = "Key-type ceiling test build";
          homepage = "https://github.com/open-quantum-safe/openssh";
          license = pkgs.lib.licenses.bsd3;
          sourceProvenance = [ pkgs.lib.sourceTypes.binaryNativeCode ];
          platforms = pkgs.lib.platforms.linux;
        };
      }) { etcDir = "/etc/ssh"; };

      generated = base.overrideAttrs (f: p: {
        nativeBuildInputs = p.nativeBuildInputs ++ [
          (pkgs.python314.withPackages (ps: [ ps.jinja2 ps.pyyaml ]))
        ];
        postPatch = (p.postPatch or "") + ''
          cp ${yml} oqs-template/generate.yml
          python3 oqs-template/generate.py
        '';
      });
    in
    generated.overrideAttrs (f: p: {
      NIX_CFLAGS_COMPILE = (p.NIX_CFLAGS_COMPILE or "") + " -Wno-implicit-function-declaration";
    });
in
build ./generate-pure31.yml
