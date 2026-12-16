# Post-quantum OpenSSH: the open-quantum-safe fork, wired into services.openssh and
# programs.ssh.
#
# Import this module. It sets the package, generates a host key for every
# post-quantum signature type, and puts the post-quantum algorithms at the head of
# the proposal list on both sides of the connection.
#
# The thing to understand before changing anything
# ===============================================
#
# OpenSSH picks the first algorithm the *client* proposed that the server also offers.
# Not the server's first match. From the fork's match.c (match_list): the outer loop
# walks the client's proposal, the inner loop searches the server's. Verified against
# the built package — server offering ssh-ed25519 first, client proposing
# ssh-mldsa-44 first, result:
#
#     kex: host key algorithm: ssh-mldsa-44
#
# So no server can force its own preference. What a server controls is membership:
# which algorithms it offers, and which host keys it actually holds. If the server has
# no key of a type, the client cannot pick it however much it wants to.
#
# Hence this module does three things at once:
#   1. generates a host key for every post-quantum type (hostKeys)
#   2. offers all of them (HostKeyAlgorithms)
#   3. accepts all of them for user keys (PubkeyAcceptedAlgorithms)
# and, on the client side, proposes them in the same order. Skip step 1 and step 2
# silently do nothing: sshd starts fine and falls back to ed25519.
#
# `^` and not `+`
# --------------
# `+` appends to OpenSSH's defaults, `^` puts your list at the head of them
# (ssh_config.5, HostKeyAlgorithms). With `+` the classic algorithms stay first, and
# the client wins with ssh-ed25519 — measured, on a server holding both an ed25519
# and an ssh-mldsa-44 host key:
#
#     -o HostKeyAlgorithms=+ssh-mldsa-44   -> ssh-ed25519
#     -o HostKeyAlgorithms=^ssh-mldsa-44   -> ssh-mldsa-44
#
# `^` is why this module uses it. It also keeps the certificate and security-key
# entries OpenSSH ships by default, which a bare list would drop.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.oqs-openssh;

  inherit (cfg.algo) signatureAlgorithms;

  # `^` + every post-quantum algorithm. One string, because programs.ssh joins list
  # elements with commas already: a list of 25 would render correctly too, but a
  # single element makes the `^` position obvious.
  pqList = lib.concatStringsSep "," signatureAlgorithms;

  pqHead = "^" + pqList;

  # classicFallback=false drops OpenSSH's own algorithms entirely, which also drops
  # certificate and security-key types. That is a post-quantum-only server: a client
  # not running this fork gets "kex: host key algorithm: (no match)".
  signatureSetting = if cfg.classicFallback then pqHead else pqList;

  # What the *client* file gets when stockCompatibleClient is on: the intersection,
  # as `^`-prefixed single strings. Both builds parse these (measured with `ssh -G -F`
  # on stock 10.6p2 and on the fork), which is the point — the file has to survive the
  # parser of whichever ssh reads it.
  #
  # No post-quantum host key name appears here because there is none to put: the fork
  # and stock 10.6p2 share 20 host key algorithms and all 20 are classic. Key exchange
  # is the half where the intersection is real, so a client on such a host still gets
  # mlkem768x25519-sha256.
  clientSignatureSetting = "^" + lib.concatStringsSep "," cfg.algo.stockCompatibleSignatures;

  clientKexSetting =
    (map (a: "^" + a) (lib.take 1 cfg.algo.stockCompatibleKex))
    ++ (lib.drop 1 cfg.algo.stockCompatibleKex);

  clientSignatureOptions =
    if cfg.stockCompatibleClient then [ clientSignatureSetting ] else [ signatureSetting ];

  clientKexOptions =
    if cfg.kexAlgorithms == null then
      null
    else if cfg.stockCompatibleClient then
      clientKexSetting
    else
      kexSetting;

  # services.openssh.settings.KexAlgorithms is typed `null or (list of string)` and
  # the sshd_config generator joins list elements with commas. `^` applies to the
  # whole list, so it goes on the first element. programs.ssh.kexAlgorithms is the
  # same shape.
  kexSetting =
    if cfg.kexAlgorithms == null then
      null
    else
      (lib.map (a: "^" + a) (lib.take 1 cfg.kexAlgorithms)) ++ (lib.drop 1 cfg.kexAlgorithms);

  # Classic algorithms the server must also hold, or a client that is not running this
  # fork gets "kex: host key algorithm: (no match)" and the connection dies before
  # authentication. Measured: a post-quantum-only server with a stock client fails
  # exactly that way.
  classicHostKeys = [
    {
      type = "ed25519";
      path = "/etc/ssh/ssh_host_ed25519_key";
    }
    {
      type = "rsa";
      bits = 4096;
      path = "/etc/ssh/ssh_host_rsa_key";
    }
  ];
in
{
  imports = [
    ./package.nix
  ];

  options.services.oqs-openssh = {
    enable = lib.mkEnableOption ''
      post-quantum OpenSSH (the open-quantum-safe fork, wired into
      services.openssh and programs.ssh)
    '';

    # The fork this host runs. The default is the shipped build — the fork's own
    # pre-generated C, which is not rebuilt from a selection — and that is fine only
    # because the default `algorithms` selection describes exactly what that build
    # implements. Change `algorithms` and this has to change with it, or the config
    # names key types the binary cannot generate, which is the freedom bug: sshd
    # offering `ssh-rsa3072-falcon1024` from a build that has no such key type.
    #
    # So the default is conditional rather than fixed: an `algorithms` selection that
    # differs from lib/default-selection.nix builds the fork from that selection.
    package = lib.mkOption {
      type = lib.types.package;
      default =
        if cfg.algorithms == (import ../lib/default-selection.nix) then
          pkgs.oqs-openssh
        else
          pkgs.oqs-openssh-with-selection cfg.algorithms;
      defaultText = lib.literalExpression ''
        if services.oqs-openssh.algorithms == lib.oqs.defaultSelection
        then pkgs.oqs-openssh
        else pkgs.oqs-openssh-with-selection services.oqs-openssh.algorithms
      '';
      description = ''
        The OpenSSH build used for both `services.openssh.package` and
        `programs.ssh.package`. Left alone it is the shipped fork; set `algorithms`
        and it becomes a fork generated from that selection, so the binary and the
        config cannot disagree about which key types exist.
      '';
    };

    sshfs = lib.mkOption {
      type = lib.types.bool;
      default = false;
      example = true;
      description = ''
        Add `oqs-sshfs`: sshfs wrapped with
        `-o ssh_command=«services.oqs-openssh.package»/bin/ssh`. sshfs shells out to
        ssh, so `programs.ssh.package` does not reach it. The wrapper follows
        `algorithms`: a host that selected a different fork gets an sshfs that speaks
        that fork's key types.
      '';
    };

    hostKeys = lib.mkOption {
      type = lib.types.listOf lib.types.attrs;
      default = cfg.algo.hostKeys ++ classicHostKeys;
      defaultText = lib.literalExpression ''
        services.oqs-openssh.algo.hostKeys ++ [ ed25519 rsa ]
      '';
      description = ''
        Written to `services.openssh.hostKeys`: one key per post-quantum signature
        type, plus ed25519 and RSA so clients without this fork can still connect.
        Generating all 25 post-quantum keys costs 736 ms of ssh-keygen on first boot
        and 285 KB in /etc/ssh: 209 KB of private keys, 76 KB of public keys. The
        private keys are the bulk of it. The five MAYO keys alone are 92 KB of
        those 209 KB; the largest single one is ssh-rsa3072-mayo2 at 15958 bytes.

        The order is the inventory's: highest NIST security category first, so
        ssh_host_mldsa_87_key is the first key listed and the first one sshd offers.
        See docs/adr/0005-security-category-priority-order.md.

        Drop the classic keys only if every client is known to run this fork.
      '';
    };

    kexAlgorithms = lib.mkOption {
      type = lib.types.nullOr (lib.types.listOf lib.types.str);
      default = cfg.algo.kexPostQuantum ++ cfg.algo.kexClassic;
      defaultText = lib.literalExpression ''
        services.oqs-openssh.algo.kexPostQuantum ++ services.oqs-openssh.algo.kexClassic
      '';
      description = ''
        Key exchange proposals, post-quantum at the head, written to sshd_config and
        ssh_config. `null` leaves both files' KexAlgorithms alone, which means
        curve25519-sha256: the fork's own compiled-in client default does not lead
        with a post-quantum KEX (checked with `ssh -G -F /dev/null`).
      '';
    };

    classicFallback = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Keep OpenSSH's own signature algorithms available. `^` already keeps them, so
        this option only changes the operator: false uses a bare list, which replaces
        the defaults and drops certificate and security-key algorithms too. Leave it
        true unless you specifically want a post-quantum-only server.
      '';
    };

    stockCompatibleClient = lib.mkOption {
      type = lib.types.bool;
      default = false;
      example = true;
      description = ''
        Write a client `ssh_config` that stock OpenSSH 10.6p2 can parse, so plain
        `ssh`, `scp`, `sftp`, `git` and `sshfs` keep working on this host without the
        fork. The server side is untouched: it still offers every post-quantum
        algorithm and still holds all the post-quantum host keys.

        The default `ssh_config` is fork-only and stock ssh exits 255 reading it —
        `Bad key types` / `Unsupported KEX algorithm`, at parse time, before it knows
        which host it is connecting to. See docs/adr/0003.

        What this option buys is the intersection, and only the intersection:
        `mlkem768x25519-sha256`, `mlkem768nistp256-sha256` and
        `sntrup761x25519-sha512@openssh.com` for key exchange, classic host keys only.
        The two builds share no post-quantum host key name, so a client on this host
        authenticates servers with ed25519/ECDSA/RSA, and a post-quantum *user* key
        (`ssh-falcon1024`, `ssh-mldsa-87`) is not offered. Key exchange stays
        post-quantum in both directions.
      '';
    };

    algo = lib.mkOption {
      type = lib.types.raw;
      internal = true;
      default = (import ../lib/selection.nix { }) cfg.algorithms;
      defaultText = lib.literalExpression ''
        (import <oqs-openssh/lib/selection.nix> { }) services.oqs-openssh.algorithms
      '';
      description = ''
        The algorithm inventory, derived from `services.oqs-openssh.algorithms`.
        Not meant to be set.
      '';
    };

    algorithms = lib.mkOption {
      # A selection, not a list of wire names: you name algorithms and their composite
      # partners, and the wire names, key types, host-key paths and the generate.yml the
      # fork's generator consumes all come out of that one list.
      #
      # Entries are either a bare algorithm name (the liboqs macro, as in
      # lib/inventory.nix) or an attrset giving it explicit composite partners.
      type = lib.types.submodule {
        options = {
          kex = lib.mkOption {
            type = lib.types.listOf (
              lib.types.oneOf [
                lib.types.str
                (lib.types.submodule {
                  options = {
                    name = lib.mkOption {
                      type = lib.types.str;
                      description = "KEM macro from lib/inventory.nix, e.g. ml_kem_1024.";
                    };
                    mix = lib.mkOption {
                      type = lib.types.nullOr (lib.types.listOf lib.types.str);
                      default = null;
                      defaultText = lib.literalExpression "null";
                      description = ''
                        Hybrid curves: `nistp256`, `nistp384`, `nistp521`, `x25519`.
                        `null` (the default) keeps the KEM's own default hybrids for its
                        NIST level; a list replaces them.
                      '';
                    };
                  };
                })
              ]
            );
            default = (import ../lib/default-selection.nix).kex;
            defaultText = lib.literalExpression "lib.oqs.defaultSelection.kex";
            description = ''
              Key exchange, in proposal order: the first name a client proposes that the
              server also offers is the one used, so this list's order is the decision.
              NIST category descending, hybrids before pure.
            '';
          };

          sig = lib.mkOption {
            type = lib.types.listOf (
              lib.types.oneOf [
                lib.types.str
                (lib.types.submodule {
                  options = {
                    name = lib.mkOption {
                      type = lib.types.str;
                      description = "Signature macro from lib/inventory.nix, e.g. falcon_1024.";
                    };
                    mix = lib.mkOption {
                      type = lib.types.nullOr (lib.types.listOf lib.types.str);
                      default = null;
                      defaultText = lib.literalExpression "null";
                      description = ''
                        The classical half of a composite host key: `rsa3072`,
                        `ecdsa_nistp256`, `ecdsa_nistp384` or `ecdsa_nistp521`. `null`
                        (the default) keeps the signature's own default partner(s) for
                        its NIST level; a list replaces them, and `mix = [ ]` is a real
                        choice — a pure post-quantum key with no composite at all.

                        A composite is never stronger than its post-quantum part and is
                        one assumption weaker to rely on than the pure key beside it:
                        `ssh-oqs.c:ssh_generic_verify` requires both halves to verify.
                      '';
                    };
                  };
                })
              ]
            );
            default = (import ../lib/default-selection.nix).sig;
            defaultText = lib.literalExpression "lib.oqs.defaultSelection.sig";
            description = ''
              Host key signatures, in proposal order, and for each one which classical
              algorithm to composite it with. Each entry costs 1 key type and each
              composite partner 1 more, against the 26-key-type ceiling in
              ssh-keyscan.c; `lib/selection.nix` refuses a selection over it at eval
              time rather than letting the build fail in the C. See
              docs/adr/0006-key-type-mask-caps-algorithm-count.md.
            '';
          };
        };
      };
      default = { };
      description = ''
        Which post-quantum algorithms this host offers, and which classical algorithm
        each post-quantum signature is composited with.

        One selection drives both halves that used to be kept in sync by hand: the
        `generate.yml` the fork's generator turns into C, and the `sshd_config` /
        `ssh_config` written here. That is what makes a composite like
        `ssh-rsa3072-falcon1024` a config edit:

            services.oqs-openssh.algorithms.sig = [
              "ml_dsa_87"
              "slh_dsa_pure_sha2_256f"
              {{
                name = "falcon_1024";
                mix = [ "ecdsa_nistp521" "rsa3072" ];
              }}
              ...
            ];

        and `services.oqs-openssh.package` rebuilds the fork with it. A name that is not
        in lib/inventory.nix, a composite partner that does not exist for that KEM, a
        selection over the key-type ceiling, or a level-1 signature with no RSA partner
        all fail at eval with a message naming the algorithm.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    services.openssh = {
      package = cfg.package;
      enable = lib.mkDefault true;
      hostKeys = lib.mkDefault cfg.hostKeys;

      settings = {
        PubkeyAcceptedAlgorithms = lib.mkDefault signatureSetting;
        HostKeyAlgorithms = lib.mkDefault signatureSetting;
      }
      // lib.optionalAttrs (kexSetting != null) {
        KexAlgorithms = kexSetting;
      };
    };

    programs.ssh = {
      package = cfg.package;

      # The client's order decides what gets used, so this is the side where the
      # `^` actually buys post-quantum.
      pubkeyAcceptedKeyTypes = lib.mkDefault clientSignatureOptions;
      hostKeyAlgorithms = lib.mkDefault clientSignatureOptions;
      # programs.ssh emits `KexAlgorithms <joined>` whenever the option is not null,
      # so an empty list would write a line with no value. Pass null through.
      kexAlgorithms = lib.mkDefault clientKexOptions;
    };

    # pkgs.oqs-sshfs is the wrapper around the *shipped* fork. A host that set
    # `algorithms` installs a different fork, and an sshfs pinned to the shipped one
    # would then be a client that cannot parse the host key its own server offers.
    # So the wrapper is built from cfg.package, the same package services.openssh and
    # programs.ssh got.
    environment.systemPackages = lib.mkIf cfg.sshfs [ (pkgs.oqs-sshfsFor cfg.package) ];

    # gvfs and plain sshfs are pinned to a *package*, not to programs.ssh, and the
    # overlay pins them to the shipped fork. On a host that set `algorithms` that pin is
    # wrong in a way that fails hard rather than degrading: the shipped fork validates
    # HostKeyAlgorithms against its own compiled key types, so it reads this selection's
    # ssh_config and exits 255 with "Bad key types" — the same failure stock OpenSSH has
    # (ADR 0003), reached from the other direction. gvfs bakes the path at compile time
    # and sshfs bakes it into its PATH wrapper, so neither can be redirected at runtime.
    #
    # Rebind both to cfg.package here, so a selection moves every ssh on the host with it.
    # Both go through the overlay's own For-functions, starting from nixpkgs' package.
    # Calling .override on the already-overridden gvfs stacks two substitutions of the
    # same @ssh_program@ patch and bakes a path that is not in the store.
    nixpkgs.overlays = [
      (self: super: {
        gvfs = self.oqs-gvfsFor cfg.package;
        sshfs-fuse = self.sshfs-fuseFor cfg.package;
      })
    ];
  };
}
