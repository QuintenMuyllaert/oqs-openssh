# The oqs-openssh package overlay, as a plain nixpkgs overlay function.
#
# Kept separate from modules/package.nix so that `nix build .#oqs-openssh` and a plain
# `nixpkgs.overlays` entry can both use it without pulling in the NixOS module.
#
# Why this shape
# ============
#
# `services.openssh.package` is not just "a package containing a sshd binary". The
# NixOS module makes three structural demands on it:
#
#   1. ${package}/etc/ssh/moduli   — settings.ModuliFile defaults to exactly this
#   2. ${package}/libexec/sftp-server — used for `Subsystem sftp`
#   3. ${package} on systemd.sshd's `path`, with sshd + ssh-keygen reachable by name
#
# nixpkgs satisfies these by calling openssh's common.nix with etcDir = "/etc/ssh",
# which makes configure install ssh_config/sshd_config/moduli inside the package. A
# build that uses installFlags = sysconfdir=$(out)/etc and installTargets =
# install-files produces a package with no etc/ssh at all, and the generated
# sshd_config then points ModuliFile at a file that does not exist.
#
# So: reuse nixpkgs' own openssh packaging (pkgs.path/.../openssh/common.nix) and feed
# it the OQS fork as `src`. We inherit the store layout, the ssh-keysign-from-PATH
# patch, the privsep patch, the LOCALE_ARCHIVE patch, PAM/FIDO support,
# --with-pid-dir=/run, the install-nokeys target, and the passthru/tests — and they
# stay in sync with nixpkgs as it evolves.
#
# Upstream fork: https://github.com/open-quantum-safe/openssh, branch OQS-v10.
# The pinned tip (4c308eff) is OpenSSH 10.4p1 + OQS 2026-08. Bump by picking a commit
# from https://github.com/open-quantum-safe/openssh/commits/OQS-v10, updating rev +
# sha256, and re-running `nix build`. nixpkgs' current patch list (locale_archive,
# dont_create_privsep_path, openssh-auth-passwd-include-stdlib) applies to 4c308eff
# with offsets, so nothing needs vendoring. ssh-keysign is handled by common.nix's
# buildFlags = [ "SSH_KEYSIGN=ssh-keysign" ], not by a patch.
final: prev:
let
  opensshPkgPath = final.path + /pkgs/tools/networking/openssh;

  oqs-openssh-unwrapped =
    final.callPackage
      (import (opensshPkgPath + /common.nix) {
        pname = "oqs-openssh";
        # Keep in sync with SSH_RELEASE in the fork's version.h, which is what
        # `ssh -V` prints: "OpenSSH_10.4-2026-08_p1, Open Quantum Safe 2026-08".
        version = "10.4-2026-08_p1";

        src = final.fetchFromGitHub {
          owner = "open-quantum-safe";
          repo = "openssh";
          rev = "4c308effc8c92dc4bcbfde10327109457626c043";
          sha256 = "sha256-vGFKOs0R6BX4DfR+hfUh52ZMgf/sBHeeHsjr/H0RbTA=";
        };

        extraConfigureFlags = [
          # liboqs splits out/dev: dev carries the headers + cmake/pkgconfig files
          # but no liboqs.so, while configure.ac wants to both -I the headers and
          # link -loqs. Hand it one merged tree.
          "--with-liboqs-dir=${
            final.symlinkJoin {
              name = "liboqs-merged";
              paths = [
                final.liboqs
                final.liboqs.dev
              ];
            }
          }"
        ];

        extraMeta = {
          description = "OpenSSH fork with post-quantum crypto (OQS)";
          homepage = "https://github.com/open-quantum-safe/openssh";
          license = final.lib.licenses.bsd3;
          sourceProvenance = [ final.lib.sourceTypes.binaryNativeCode ];
          platforms = final.lib.platforms.linux;
        };
      })
      {
        # The one line that makes services.openssh work: configure installs ssh_config,
        # sshd_config and moduli under the package's etc/ssh.
        etcDir = "/etc/ssh";
      };

  # The fork's own added C code has implicit function declarations; gcc 16 turns those
  # into hard errors. Relax only that warning.
  oqs-openssh = oqs-openssh-unwrapped.overrideAttrs (
    f: p: {
      NIX_CFLAGS_COMPILE = (p.NIX_CFLAGS_COMPILE or "") + " -Wno-implicit-function-declaration";
    }
  );

  # Every algorithm liboqs 0.16.0 ships, enabled. The fork ships pre-generated C —
  # oqs-template/generate.py is not run by the build — so this swaps in a generated
  # generate.yml and runs the generator in postPatch. Same packaging as above.
  oqs-openssh-all = final.callPackage (import ./scratch/all-package.nix) {
    src = oqs-openssh-unwrapped.src;
    generateYml = ./scratch/generate-all.yml;
    pname = "oqs-openssh-all";
    # The fork's version.h string does not change when algorithms are added, so
    # `ssh -V` prints the same thing as the shipped package.
    version = "10.4-2026-08_p1";
  };

  # Every KEX liboqs 0.16.0 ships, enabled, with the fork's current signature set.
  # The signature side is capped by ssh-keyscan.c: each key type gets a bit in a
  # uint64_t mask (`#define KT_X ((uint64_t)1<<N)`), so the number of key types is
  # bounded by 64. 221 sigs x 4 composites = 514 key types needs shifts past 63,
  # which is undefined and emits duplicate `case` values — the build fails with
  # "duplicate case value" in ssh-keyscan.c. This mode keeps key types at 32.
  oqs-openssh-kex-all = final.callPackage (import ./scratch/all-package.nix) {
    src = oqs-openssh-unwrapped.src;
    generateYml = ./scratch/generate-kex-all.yml;
    pname = "oqs-openssh-kex-all";
    version = "10.4-2026-08_p1";
  };

  # sshfs shells out to ssh, so programs.ssh.package does not reach it: sshfs resolves
  # `ssh` on a PATH of its own. nixpkgs builds sshfs-fuse with
  #
  #     wrapProgram $out/bin/sshfs --prefix PATH : "${openssh}/bin"
  #
  # so plain sshfs carries a hardcoded PATH entry to stock openssh. Stock openssh
  # cannot parse the ssh_config this module writes — it exits 255 with "Bad key types"
  # and "Unsupported KEX algorithm" — and plain sshfs then fails against this module's
  # own sshd with "read: Connection reset by peer". Measured on a live system.
  #
  # Rebinding sshfs-fuse's openssh argument fixes the plain binary at its source.
  # pkgs.sshfs is an alias of pkgs.sshfs-fuse, so the override carries through the
  # alias, and stock openssh leaves the system closure entirely.
  sshfs-fuse = prev.sshfs-fuse.override { openssh = oqs-openssh; };
  # gvfs's sftp backend shells out to ssh the same way, and nixpkgs hardcodes the
  # path at compile time rather than on a PATH:
  #
  #     patches = [ (replaceVars ./hardcode-ssh-path.patch {
  #       ssh_program = "${lib.getBin openssh}/bin/ssh";
  #     }) ];
  #
  # which becomes -DSSH_PROGRAM="…/openssh-10.6p2/bin/ssh" in daemon/meson.build. The
  # string ends up inside libexec/.gvfsd-sftp-wrapped, so no environment variable and
  # no programs.ssh.package setting can redirect it. On freedom that was the last
  # stock openssh left in the system closure after the sshfs rebind:
  #
  #     nix why-depends /run/current-system …-openssh-10.6p2
  #     └───…-system-path
  #         └───…-gvfs-1.62.0
  #             └───…-openssh-10.6p2
  #
  # gvfs takes openssh as a top-level argument on 25.05, 26.05 and unstable, so the
  # same override works on every channel in this repo.
  gvfs = prev.gvfs.override { openssh = oqs-openssh; };

  # oqs-sshfs stays as the explicit name: it pins the client with -o ssh_command=
  # instead of depending on a PATH entry.
  oqs-sshfs = final.symlinkJoin {
    name = "oqs-sshfs";
    paths = [ final.sshfs ];
    nativeBuildInputs = [ final.makeWrapper ];
    postBuild = ''
      makeWrapper ${final.sshfs}/bin/sshfs $out/bin/oqs-sshfs \
        --add-flags "-o ssh_command=${oqs-openssh}/bin/ssh"
    '';
    meta = {
      description = "sshfs wired to use the OQS OpenSSH client";
      homepage = "https://github.com/open-quantum-safe/openssh";
      license = final.lib.licenses.bsd3;
    };
  };
in
{
  inherit
    oqs-openssh
    oqs-openssh-all
    oqs-openssh-kex-all
    oqs-openssh-unwrapped
    oqs-sshfs
    ;

  # Not a new package: the same sshfs-fuse, with its ssh rebound. Exporting it from
  # the overlay is what replaces pkgs.sshfs system-wide.
  inherit sshfs-fuse;

  # Same for gvfs: the same derivation, with its hardcoded ssh_program pointing at
  # the fork. Exporting it is what keeps stock openssh out of the system closure.
  inherit gvfs;
}
