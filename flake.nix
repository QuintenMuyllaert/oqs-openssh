{
  description = "Post-quantum OpenSSH (open-quantum-safe fork) as a NixOS module";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }@inputs:
    let
      systems = [ "x86_64-linux" ];

      # A NixOS system that exists only so the checks have something real to inspect:
      # this flake's own module, enabled with its defaults.
      checkConfig = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [
          self.nixosModules.default
          {
            services.oqs-openssh = {
              enable = true;
              sshfs = true;
            };
            networking.hostName = "oqs-check";
            system.stateVersion = "24.11";

            # This system is never booted; it exists so the checks can read the
            # sshd_config and ssh_config the module generates. flake check still
            # insists a NixOS configuration look bootable.
            boot.loader.grub.enable = false;
            boot.kernelParams = [ "console=tty1" ];
            fileSystems."/" = {
              device = "/dev/disk/by-label/oqs-check";
              fsType = "ext4";
            };
          }
        ];
      };

      cfg = checkConfig.config.services.oqs-openssh;

      # sshd_config is written with `source` (a built file); ssh_config is written with
      # `text`. Reading .text off sshd_config gives null, which is a mistake worth
      # remembering: the two files are built by different code paths.
      sshdConfig = checkConfig.config.environment.etc."ssh/sshd_config".source;
      sshConfigText = checkConfig.config.environment.etc."ssh/ssh_config".text;

      # "type<TAB>bits<TAB>path" per line, so a check can keygen exactly what the
      # module asks sshd-keygen to keygen.
      hostKeysTsvText = builtins.concatStringsSep "\n" (
        map
          (k: "${k.type}\t${toString (k.bits or 0)}\t${k.path}")
          cfg.hostKeys
      ) + "\n";

      forAllSystems = f: builtins.listToAttrs (
        map
          (system: {
            name = system;
            value = f system (nixpkgs.legacyPackages.${system}.appendOverlays [ self.overlays.default ]);
          })
          systems
      );
    in
    {
      overlays.default = import ./overlay.nix;

      nixosModules = {
        default = import ./modules/default.nix;
        package = import ./modules/package.nix;
      };

      lib.algorithms = import ./lib/algorithms.nix { };

      nixosConfigurations.check = checkConfig;

      packages = forAllSystems (
        system: pkgs:
        {
          default = pkgs.oqs-openssh;
          oqs-openssh = pkgs.oqs-openssh;
          oqs-sshfs = pkgs.oqs-sshfs;
        }
      );

      checks = forAllSystems (
        system: pkgs:
        {
          # The bug that makes this package non-trivial: without etcDir = "/etc/ssh"
          # the package has no moduli file, services.openssh.settings.ModuliFile points
          # at a path that does not exist, and sshd starts and then refuses to serve.
          package-layout = pkgs.runCommand "oqs-check-package-layout" { } ''
            fail() { echo "missing: $1" >&2; exit 1; }
            P=${pkgs.oqs-openssh}
            test -f $P/etc/ssh/moduli      || fail "etc/ssh/moduli"
            test -f $P/etc/ssh/sshd_config || fail "etc/ssh/sshd_config"
            test -x $P/bin/sshd            || fail "bin/sshd"
            test -x $P/bin/ssh             || fail "bin/ssh"
            test -x $P/bin/ssh-keygen      || fail "bin/ssh-keygen"
            test -x $P/libexec/ssh-keysign || fail "libexec/ssh-keysign"
            test -x $P/libexec/sftp-server || fail "libexec/sftp-server"
            # nixpkgs patches sshd to find ssh-keysign through PATH rather than a
            # hardcoded path, which is why it sits in libexec next to sftp-server.
            # sshd-keygen runs with path = [ services.openssh.package ] and calls
            # ssh-keygen by name, so the fork's ssh-keygen has to be the one that
            # knows these key types. Stock OpenSSH 10.6 knows mldsa44-ed25519 only.
            $P/bin/ssh-keygen -q -t mldsa44-ed25519 -f ./hk1 -N "" || fail "keygen mldsa44-ed25519"
            $P/bin/ssh-keygen -q -t ssh-mldsa-87 -f ./hk2 -N ""    || fail "keygen ssh-mldsa-87"
            touch $out
          '';

          # Every host key the module asks for has to be keygen-able by the fork, and
          # sshd has to accept the sshd_config the module actually generates.
          sshd-config = pkgs.runCommand "oqs-check-sshd-config" {
            buildInputs = [ pkgs.oqs-openssh ];
          } ''
            set -e
            mkdir -p $out keys
            n=0
            while IFS=$'\t' read -r type bits path; do
              [ -n "$type" ] || continue
              name=$(basename "$path")
              if [ "$bits" != "0" ]; then
                ssh-keygen -q -t "$type" -b "$bits" -f "keys/$name" -N ""
              else
                ssh-keygen -q -t "$type" -f "keys/$name" -N ""
              fi
              chmod 600 "keys/$name"
              n=$((n+1))
            done < ${pkgs.writeText "host-keys.tsv" hostKeysTsvText}
            if [ "$n" -lt 27 ]; then
              echo "expected at least 27 host keys, generated $n" >&2
              exit 1
            fi
            echo "$n" > $out/host-key-count

            sed "s#^HostKey /etc/ssh/#HostKey $PWD/keys/#" ${sshdConfig} > sshd_config
            sshd -t -f sshd_config
            sshd -G -f sshd_config > $out/sshd_config.expanded
          '';

          # Post-quantum at the head of both generated files. `^` is what puts it
          # there: `+` appends behind ssh-ed25519, and the client then negotiates
          # ssh-ed25519. Measured on a server holding both an ed25519 and an
          # ssh-mldsa-44 host key.
          pq-at-the-head = pkgs.runCommand "oqs-check-pq-head" { } ''
            mkdir -p $out
            cp ${sshdConfig} $out/sshd_config
            cp ${pkgs.writeText "ssh_config" sshConfigText} $out/ssh_config
            grep '^HostKeyAlgorithms \^ssh-mldsa44-ed25519@openssh.com' $out/sshd_config
            grep '^PubkeyAcceptedAlgorithms \^ssh-mldsa44-ed25519@openssh.com' $out/sshd_config
            grep '^KexAlgorithms \^mlkem768x25519-sha256' $out/sshd_config
            grep '^HostKeyAlgorithms \^ssh-mldsa44-ed25519@openssh.com' $out/ssh_config
            grep '^PubkeyAcceptedKeyTypes \^ssh-mldsa44-ed25519@openssh.com' $out/ssh_config
            grep '^KexAlgorithms \^mlkem768x25519-sha256' $out/ssh_config
            # ModuliFile and sftp-server have to resolve inside the package.
            grep "^ModuliFile ${pkgs.oqs-openssh}/etc/ssh/moduli" $out/sshd_config
            grep "^Subsystem sftp ${pkgs.oqs-openssh}/libexec/sftp-server" $out/sshd_config
          '';

          # sshfs shells out to ssh, so programs.ssh.package does not reach it.
          sshfs-wrapper = pkgs.runCommand "oqs-check-sshfs-wrapper" { } ''
            grep -F "ssh_command=${pkgs.oqs-openssh}/bin/ssh" \
              ${pkgs.oqs-sshfs}/bin/oqs-sshfs > $out
          '';

          # The plain sshfs binary has to reach the OQS client too, not just oqs-sshfs.
          # nixpkgs wraps sshfs-fuse with `--prefix PATH : "''${openssh}/bin"`, so
          # without rebinding that argument plain sshfs carries a hardcoded PATH entry
          # to stock openssh. Stock openssh exits 255 reading the ssh_config this module
          # writes, and sshfs then fails with "read: Connection reset by peer".
          sshfs-plain-client = pkgs.runCommand "oqs-check-sshfs-plain-client" { } ''
            fail() { echo "$1" >&2; exit 1; }
            W=${pkgs.sshfs}/bin/sshfs
            grep -F "${pkgs.oqs-openssh}/bin" "$W" \
              || fail "plain sshfs does not put the OQS client on its PATH"
            # The wrapper hardcodes the PATH entry, so any openssh store path in it that
            # is not the fork means stock openssh is still shadowing the OQS client.
            # This reads the wrapper rather than a nix-store query: a runCommand sandbox
            # has no store database to query.
            if grep -o '/nix/store/[a-z0-9]*-openssh[^/]*/' "$W" | grep -vF "${pkgs.oqs-openssh}/" | grep .; then
              echo "stock openssh is still on sshfs' PATH" >&2
              exit 1
            fi
            touch $out
          '';

          # A classic ed25519 and rsa host key have to stay in the list, or a client
          # that is not running this fork gets "kex: host key algorithm: (no match)".
          classic-host-keys = pkgs.runCommand "oqs-check-classic-host-keys" { } ''
            grep '^HostKey /etc/ssh/ssh_host_ed25519_key$' ${sshdConfig}
            grep '^HostKey /etc/ssh/ssh_host_rsa_key$' ${sshdConfig}
            touch $out
          '';
        }
      );
    };
}
