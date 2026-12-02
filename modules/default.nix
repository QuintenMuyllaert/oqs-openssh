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
    if cfg.stockCompatibleClient then
      [ clientSignatureSetting ]
    else
      [ signatureSetting ];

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
      (lib.map (a: "^" + a) (lib.take 1 cfg.kexAlgorithms))
      ++ (lib.drop 1 cfg.kexAlgorithms);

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

    package = lib.mkPackageOption pkgs "oqs-openssh" { };

    sshfs = lib.mkOption {
      type = lib.types.bool;
      default = false;
      example = true;
      description = ''
        Add `oqs-sshfs`: sshfs wrapped with
        `-o ssh_command=«oqs-openssh»/bin/ssh`. sshfs shells out to ssh, so
        `programs.ssh.package` does not reach it.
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
      default = import ../lib/algorithms.nix { };
      description = "The algorithm inventory. Not meant to be set.";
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

    environment.systemPackages = lib.mkIf cfg.sshfs [ pkgs.oqs-sshfs ];
  };
}
