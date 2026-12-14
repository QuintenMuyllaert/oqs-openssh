# The HQC fork, built with -DDEBUG_KEXECDH so the KEX blob dumps compile in.
#
# kexoqs.c in the fork has a blob dump that is commented out:
#
#     /* #ifdef DEBUG_KEXECDH
#       dump_digest("server cipher text:", ciphertext, OQS_KEM_##ALG##_length_ciphertext);
#       #endif */
#
# The `OQS_KEM_##ALG##_length_ciphertext` form is a leftover from the per-algorithm
# code shape; in the current generic functions the length is kem->length_ciphertext.
# This tree has that line uncommented and corrected, plus a client public key dump in
# kex_kem_generic_keypair.
#
# Run: nix build -f scratch/hqc-debug.nix --no-link --print-out-paths
{
  pkgs ? import <nixpkgs> { },
}:
let
  common = pkgs.callPackage (
    import (pkgs.path + /pkgs/tools/networking/openssh/common.nix) {
      pname = "oqs-openssh-hqc-dbg";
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
        description = "OQS OpenSSH fork with HQC enabled and KEX blob dumps compiled in";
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
    NIX_CFLAGS_COMPILE =
      (p.NIX_CFLAGS_COMPILE or "") + " -Wno-implicit-function-declaration -DDEBUG_KEXECDH";
  }
)
