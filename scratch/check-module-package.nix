# Does a changed `algorithms` selection actually change the package?
#
#   nix eval --impure --raw -f scratch/check-module-package.nix
#
# The point: the config side and the build side come from one list, so a composite
# asked for in the module shows up as a key type the binary implements and as a host
# key sshd is asked to generate. That is the drift that bit freedom — a config naming
# a key type the build did not have — checked here instead of on a live system.
#
# A real nixosSystem, not evalModules: the sshd_config is written by nixpkgs' own
# services.openssh module, so the full module tree has to be present for
# environment.etc."ssh/sshd_config" to exist. Same shape as the systems in flake.nix,
# same reason: never booted, it exists so a check can read the files it generates.
let
  flake = builtins.getFlake (builtins.toString ../.);
  pkgs = flake.inputs.nixpkgs.legacyPackages.${builtins.currentSystem};
  d = import ../lib/default-selection.nix;

  eval =
    mods:
    (flake.inputs.nixpkgs.lib.nixosSystem {
      system = builtins.currentSystem;
      modules = [
        ../modules/default.nix
        {
          services.oqs-openssh.enable = true;
          networking.hostName = "oqs-selection-check";
          system.stateVersion = "24.11";
          boot.loader.grub.enable = false;
          boot.kernelParams = [ "console=tty1" ];
          fileSystems."/" = {
            device = "/dev/disk/by-label/oqs-check";
            fsType = "ext4";
          };
        }
      ]
      ++ mods;
    }).config;

  # The shipped default: no algorithms set at all.
  plain = eval [ ];

  # The same signatures, with falcon_1024 given an rsa3072 partner next to its
  # ecdsa_nistp521 one. 10 signatures + 15 composites = 25 key types, one under
  # the 26 ceiling.
  falconRsa = eval [
    {
      services.oqs-openssh.algorithms = {
        kex = d.kex;
        sig = [
          "ml_dsa_87"
          "slh_dsa_pure_sha2_256f"
          {
            name = "falcon_1024";
            mix = [
              "ecdsa_nistp521"
              "rsa3072"
            ];
          }
          "mayo_5"
          "ml_dsa_65"
          "mayo_3"
          "ml_dsa_44"
          "slh_dsa_pure_sha2_128f"
          "falcon_512"
          "mayo_2"
        ];
      };
    }
  ];

  o = c: c.services.oqs-openssh;

  grepFalcon = xs: builtins.filter (k: builtins.match ".*falcon.*" k != null) xs;
  grepFalconKeys = xs: builtins.filter (k: builtins.match ".*falcon.*" k.type != null) xs;

  line = label: v: "${label}: ${builtins.toJSON v}";

  # sshd_config is written with `source`, ssh_config with `text`. Reading .text off
  # sshd_config gives null.
  grepLine =
    c: prefix:
    let
      file = c.environment.etc."ssh/sshd_config".source;
      lines = builtins.filter (l: builtins.isString l && l != "") (
        builtins.split "\n" (builtins.readFile file)
      );
      hits = builtins.filter (l: builtins.match prefix l != null) lines;
    in
    if hits == [ ] then "(no such line)" else builtins.head hits;

  report =
    name: c:
    builtins.concatStringsSep "\n" [
      "=== ${name} ==="
      (line "package" (o c).package.pname)
      (line "keyTypes (generated)" (o c).algo.keyTypes)
      (line "falcon signatureAlgorithms" (grepFalcon (o c).algo.signatureAlgorithms))
      (line "falcon hostKeys" (map (k: k.type) (grepFalconKeys (o c).hostKeys)))
      "HostKeyAlgorithms: ${grepLine c "HostKeyAlgorithms .*"}"
      "\n"
    ];
in
(report "default selection (no algorithms set)" plain)
+ (report "falcon_1024 with mix = [ ecdsa_nistp521 rsa3072 ]" falconRsa)
