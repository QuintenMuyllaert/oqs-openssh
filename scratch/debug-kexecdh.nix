# The fork at the pinned rev, built with -DDEBUG_KEXECDH and nothing else changed.
#
# The point: kexmlkem768x25519.c has 14 dump_digest calls behind
# #ifdef DEBUG_KEXECDH. That gate is compile time, so `ssh -o LogLevel=DEBUG3`
# on the normal package can never print a KEX blob. Building with this flag makes
# the fork's own mlkem768x25519 module print client public key, server public key,
# ciphertext and the encoded shared secret, with no source change.
#
# The OQS-generated modules (kexoqs.c, kexoqsx25519.c, kexoqsecdh.c) have the same
# gate commented out, so this build prints nothing for a pure OQS KEX.
#
# Run: nix build -f scratch/debug-kexecdh.nix --no-link --print-out-paths
{
  pkgs ? import <nixpkgs> { },
}:
let
  common = pkgs.callPackage (
    import (pkgs.path + /pkgs/tools/networking/openssh/common.nix) {
      pname = "oqs-openssh-dbg";
      version = "10.4-2026-08_p1";
      src = final_fetch;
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
        description = "OQS OpenSSH fork at the pinned rev, with KEX blob dumps compiled in";
        homepage = "https://github.com/open-quantum-safe/openssh";
        license = pkgs.lib.licenses.bsd3;
        sourceProvenance = [ pkgs.lib.sourceTypes.binaryNativeCode ];
        platforms = pkgs.lib.platforms.linux;
      };
    }
  );

  # The same pinned source the overlay fetches, so this build differs from the
  # package by exactly one flag.
  final_fetch = pkgs.fetchFromGitHub {
    owner = "open-quantum-safe";
    repo = "openssh";
    rev = "4c308effc8c92dc4bcbfde10327109457626c043";
    sha256 = "sha256-vGFKOs0R6BX4DfR+hfUh52ZMgf/sBHeeHsjr/H0RbTA=";
  };
in
(common { etcDir = "/etc/ssh"; }).overrideAttrs (
  f: p: {
    NIX_CFLAGS_COMPILE =
      (p.NIX_CFLAGS_COMPILE or "") + " -Wno-implicit-function-declaration -DDEBUG_KEXECDH";
  }
)
