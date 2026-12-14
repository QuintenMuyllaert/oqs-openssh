# The "all algorithms" fork, built the way overlay.nix builds the real one: nixpkgs'
# openssh packaging, the pinned fork tarball as src, and the generator run in
# postPatch. The generator is not run by the fork's build, so this is what makes
# generate.yml the source of truth.
#
# overlay.nix uses it for oqs-openssh-kex-all, which builds. The all mode is not
# exported as a package: 513 key types fails the ssh-keyscan.c mask. scratch/ceiling.nix
# is the failing-side test, and it builds the smaller boundary cases.
{
  pkgs,
  src,
  generateYml,
  pname,
  version,
}:
let
  base = pkgs.callPackage (import (pkgs.path + /pkgs/tools/networking/openssh/common.nix) {
    inherit pname version;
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
      description = "OpenSSH fork with every liboqs algorithm enabled";
      homepage = "https://github.com/open-quantum-safe/openssh";
      license = pkgs.lib.licenses.bsd3;
      sourceProvenance = [ pkgs.lib.sourceTypes.binaryNativeCode ];
      platforms = pkgs.lib.platforms.linux;
    };
  }) { etcDir = "/etc/ssh"; };

  # The fork ships pre-generated C. Swap in the generated generate.yml and run
  # oqs-template/generate.py before configure, so the C the compiler sees is the
  # C the algorithm list says it should be.
  generated = base.overrideAttrs (
    f: p: {
      nativeBuildInputs = p.nativeBuildInputs ++ [
        (pkgs.python314.withPackages (ps: [
          ps.jinja2
          ps.pyyaml
        ]))
      ];
      postPatch = (p.postPatch or "") + ''
        cp ${generateYml} oqs-template/generate.yml
        python3 oqs-template/generate.py
      '';
    }
  );

  # The fork's added C has implicit function declarations; gcc 16 makes those errors.
  patched = generated.overrideAttrs (
    f: p: {
      NIX_CFLAGS_COMPILE = (p.NIX_CFLAGS_COMPILE or "") + " -Wno-implicit-function-declaration";
    }
  );
in
patched
