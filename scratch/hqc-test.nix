# Builds the fork with HQC enabled, from a patched source tree, against the
# liboqs nixpkgs currently pins (0.16.0). This is the test of the claim in
# docs/measured.md: that enabling HQC is a template rename, not a cmake flag.
#
# The patched tree is /tmp/forkpatch: generate.yml with hqc_128/192/256 renamed
# to hqc_1/3/5 (the names liboqs 0.16.0 defines) and enable: true, then the
# fork's own oqs-template/generate.py run over it.
#
# Run: nix build -f scratch/hqc-test.nix --no-link --print-out-paths
{
  pkgs ? import <nixpkgs> { },
}:
let
  # common.nix is a function returning a derivation-maker: the import takes the
  # static args, and callPackage fills the nixpkgs ones (fetchurl, lib, …).
  # Calling the returned function directly fails with
  # "function 'anonymous lambda' called without required argument 'fetchurl'".
  common = pkgs.callPackage (
    import (pkgs.path + /pkgs/tools/networking/openssh/common.nix) {
      pname = "oqs-openssh-hqc";
      version = "10.4-2026-08_p1";
      src = /tmp/forkpatch;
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
        description = "OQS OpenSSH fork with HQC enabled";
        homepage = "https://github.com/open-quantum-safe/openssh";
        license = pkgs.lib.licenses.bsd3;
        sourceProvenance = [ pkgs.lib.sourceTypes.binaryNativeCode ];
        platforms = pkgs.lib.platforms.linux;
      };
    }
  );
in
(common { etcDir = "/etc/ssh"; }).overrideAttrs (
  f: p: {
    NIX_CFLAGS_COMPILE = (p.NIX_CFLAGS_COMPILE or "") + " -Wno-implicit-function-declaration";
  }
)
