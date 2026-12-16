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

  # Every KEX liboqs 0.16.0 ships, enabled, with the fork's current signature set.
  # The signature side is capped by ssh-keyscan.c: each key type gets a bit in a
  # uint64_t mask (`#define KT_X ((uint64_t)1<<N)`), and the switch is on int, so the
  # last shift that fits is 32, so the ceiling is 26 key types. The fragment adds 24 key
  # types, shifts 7 to 30. 221 sigs gives 513 fragment key types, shifts 7 to 519, 487 of
  # them past 32, which emits 487 duplicate `case` values — the build fails with
  # "duplicate case value" in ssh-keyscan.c. This mode keeps the fragment at 24. See
  # docs/adr/0006-key-type-mask-caps-algorithm-count.md.
  oqs-openssh-kex-all = final.callPackage (import ./scratch/all-package.nix) {
    src = oqs-openssh-unwrapped.src;
    generateYml = ./scratch/generate-kex-all.yml;
    pname = "oqs-openssh-kex-all";
    version = "10.4-2026-08_p1";
  };

  # A fork built from a selection instead of from the fork's own pre-generated C.
  #
  # The shipped oqs-openssh above never runs oqs-template/generate.py: the tarball
  # already contains the generated C, so its algorithm set is whatever the OQS project
  # chose. This one takes a selection — which KEMs, which signatures, and for each
  # signature which classical partner to composite it with — renders it as
  # generate.yml, and runs the generator in postPatch.
  #
  # That is what makes "which key combos do I want" a config question rather than a
  # fork-editing question: { name = "falcon_1024"; mix = [ "ecdsa_nistp521" "rsa3072" ]; }
  # produces ssh-rsa3072-falcon1024 in the binary, and the same selection is what the
  # NixOS module writes into sshd_config. Neither side can name an algorithm the other
  # does not have, because both come from one list.
  #
  # lib/selection.nix checks the two fork constraints at eval time, so an over-ceiling
  # selection or a level-1 signature with no RSA partner fails here with a message
  # naming the algorithm instead of after a full dependency build.
  oqs-openssh-with-selection =
    selection:
    let
      s = (import ./lib/selection.nix { }) selection;
    in
    final.callPackage (import ./scratch/all-package.nix) {
      src = oqs-openssh-unwrapped.src;
      generateYml = final.writeText "generate.yml" s.generateYml;
      # pname and version are deliberately identical to the shipped package, and that is
      # a packaging constraint, not an oversight. gvfs bakes -DSSH_PROGRAM into
      # libexec/.gvfsd-sftp-wrapped at compile time, and the baked path comes out
      # corrupted for any openssh whose store name is longer than this one: the tail is
      # duplicated (…-10.4-2026-08_p16-08_p1) or the string is truncated into the next
      # argv literal (…-10.4-2026-08_p1/bin/ss-oForwardX11 no). Either way the path is
      # not in the store and gvfsd-sftp cannot exec it. Measured across 15 name shapes,
      # with the boundary at 28 characters; see docs/adr/0008 and checks.selection-package.
      #
      # The selection is still distinguishable: it is a different store path, so
      # `nix why-depends` shows a different hash from the shipped build.
      pname = "oqs-openssh";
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
  #
  # A function of the package, like oqs-sshfsFor and oqs-gvfsFor below: a host that set
  # `algorithms` has to rebind sshfs to its own fork, and it has to start from
  # prev.sshfs-fuse. Overriding the already-overridden package stacks the substitution.
  sshfs-fuseFor = openssh: prev.sshfs-fuse.override { inherit openssh; };

  sshfs-fuse = sshfs-fuseFor oqs-openssh;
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
  # Exposed as a function of the package for the same reason as oqs-sshfsFor below: a
  # host that set `algorithms` has to rebind gvfs to its own package, and calling
  # .override on the already-overridden gvfs stacks two substitutions of the same
  # @ssh_program@ patch. Start from prev.gvfs instead.
  oqs-gvfsFor = openssh: prev.gvfs.override { inherit openssh; };

  gvfs = oqs-gvfsFor oqs-openssh;

  # oqs-sshfs stays as the explicit name: it pins the client with -o ssh_command=
  # instead of depending on a PATH entry.
  #
  # It is a function of the package, because the package is a function of the
  # selection: a client that cannot parse `ssh-rsa3072-falcon1024` is a client that
  # cannot mount the host offering it. The module passes its own cfg.package through.
  oqs-sshfsFor =
    openssh:
    final.symlinkJoin {
      name = "oqs-sshfs";
      paths = [ final.sshfs ];
      nativeBuildInputs = [ final.makeWrapper ];
      postBuild = ''
        makeWrapper ${final.sshfs}/bin/sshfs $out/bin/oqs-sshfs \
          --add-flags "-o ssh_command=${openssh}/bin/ssh"
      '';
      meta = {
        description = "sshfs wired to use the OQS OpenSSH client";
        homepage = "https://github.com/open-quantum-safe/openssh";
        license = final.lib.licenses.bsd3;
      };
    };

  oqs-sshfs = oqs-sshfsFor oqs-openssh;
in
{
  inherit
    oqs-openssh
    oqs-openssh-kex-all
    oqs-openssh-unwrapped
    oqs-openssh-with-selection
    oqs-sshfs
    # Exported as well as oqs-sshfs: the module has to build the wrapper around its
    # own cfg.package, which is a function of the selection. oqs-sshfs is this
    # function applied to the shipped fork, which is the right thing for a plain
    # `nix build .#oqs-sshfs` and the wrong thing for a host that selected something
    # else.
    oqs-sshfsFor
    ;

  # Not a new package: the same sshfs-fuse, with its ssh rebound. Exporting it from
  # the overlay is what replaces pkgs.sshfs system-wide.
  inherit sshfs-fuse;

  # Same for gvfs: the same derivation, with its hardcoded ssh_program pointing at
  # the fork. Exporting it is what keeps stock openssh out of the system closure.
  inherit gvfs;

  # The two rebinding functions, so a host with a non-default `algorithms` selection can
  # rebind them to its own fork. They start from prev.<name>, not from the overridden
  # gvfs/sshfs-fuse in this overlay.
  inherit oqs-gvfsFor sshfs-fuseFor;
}
