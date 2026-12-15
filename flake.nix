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

      # A second system, same module, with the stock-compatible client config on.
      # It exists so a check can hand the generated ssh_config to stock OpenSSH's
      # own parser and see whether it survives.
      stockClientConfig = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [
          self.nixosModules.default
          {
            services.oqs-openssh = {
              enable = true;
              stockCompatibleClient = true;
            };
            networking.hostName = "oqs-stock-client";
            system.stateVersion = "24.11";
            boot.loader.grub.enable = false;
            boot.kernelParams = [ "console=tty1" ];
            fileSystems."/" = {
              device = "/dev/disk/by-label/oqs-stock-client";
              fsType = "ext4";
            };
          }
        ];
      };

      cfg = checkConfig.config.services.oqs-openssh;

      # A third system: the same module with a non-default selection, so a check can
      # read the sshd_config and the package that selection produces. falcon_1024 gets
      # an rsa3072 partner next to its ecdsa_nistp521 one — 10 signatures + 15
      # composites = 25 key types, one under the 26 ceiling. This is the composite the
      # shipped fork does not have, so the check proves the selection reaches the C.
      selectionConfig = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [
          self.nixosModules.default
          {
            services.oqs-openssh = {
              enable = true;
              # On so the check can assert the sshfs wrapper follows the selection too.
              sshfs = true;
              algorithms = {
                kex = (import ./lib/default-selection.nix).kex;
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
            };
            networking.hostName = "oqs-selection";
            system.stateVersion = "24.11";
            boot.loader.grub.enable = false;
            boot.kernelParams = [ "console=tty1" ];
            fileSystems."/" = {
              device = "/dev/disk/by-label/oqs-check";
              fsType = "ext4";
            };
          }
        ];
      };

      # The ceiling guard has to fire at eval, so it is evaluated here rather than in a
      # build sandbox that has no nix to ask. 10 signatures each with two classical
      # partners is 30 generated key types against a ceiling of 26; forcing .keyTypes
      # runs the check, and tryEval turns the throw into a value a check can assert on.
      # A let binding nobody reads never evaluates, so overCeilingGuard is read below.
      overCeiling = (import ./lib/selection.nix { }) {
        kex = [ "ml_kem_768" ];
        sig =
          map
            (n: {
              name = n;
              mix = [
                "ecdsa_nistp256"
                "rsa3072"
              ];
            })
            [
              "ml_dsa_87"
              "slh_dsa_pure_sha2_256f"
              "falcon_1024"
              "mayo_5"
              "ml_dsa_65"
              "mayo_3"
              "ml_dsa_44"
              "slh_dsa_pure_sha2_128f"
              "falcon_512"
              "mayo_2"
            ];
      };
      overCeilingGuard = builtins.tryEval overCeiling.keyTypes;

      # sshd_config is written with `source` (a built file); ssh_config is written with
      # `text`. Reading .text off sshd_config gives null, which is a mistake worth
      # remembering: the two files are built by different code paths.
      sshdConfig = checkConfig.config.environment.etc."ssh/sshd_config".source;
      sshConfigText = checkConfig.config.environment.etc."ssh/ssh_config".text;

      # The stock-compatible system's two files: the client one is the point of the
      # check, the server one is there to prove it did not move.
      stockClientSshConfigText = stockClientConfig.config.environment.etc."ssh/ssh_config".text;
      stockClientSshdConfig = stockClientConfig.config.environment.etc."ssh/sshd_config".source;

      # "type<TAB>bits<TAB>path" per line, so a check can keygen exactly what the
      # module asks sshd-keygen to keygen.
      hostKeysTsvText =
        builtins.concatStringsSep "\n" (
          map (k: "${k.type}\t${toString (k.bits or 0)}\t${k.path}") cfg.hostKeys
        )
        + "\n";

      # The same inventory as plain text, for checks.priority-order. Computed here
      # because the check runs in a build sandbox with no nix to ask.
      signatureLevelsText = builtins.concatStringsSep " " (
        map builtins.toString cfg.algo.signatureLevels
      );

      kexLevelsText = builtins.concatStringsSep " " (
        map (n: builtins.toString cfg.algo.kexLevel.${n}) cfg.algo.kexPostQuantum
      );

      algorithmNamesText =
        builtins.concatStringsSep "\n" (cfg.algo.signatureAlgorithms ++ cfg.algo.kexAlgorithms) + "\n";

      forAllSystems =
        f:
        builtins.listToAttrs (
          map (system: {
            name = system;
            value = f system (nixpkgs.legacyPackages.${system}.appendOverlays [ self.overlays.default ]);
          }) systems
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
      nixosConfigurations.stockClient = stockClientConfig;

      packages = forAllSystems (
        system: pkgs: {
          default = pkgs.oqs-openssh;
          oqs-openssh = pkgs.oqs-openssh;
          oqs-openssh-kex-all = pkgs.oqs-openssh-kex-all;
          oqs-sshfs = pkgs.oqs-sshfs;
        }
      );

      # The fork ships pre-generated C: oqs-template/generate.py is not run by the
      # build, so changing which algorithms exist means editing generate.yml and
      # running the generator by hand. It needs jinja2 and pyyaml, which are not in
      # the package's own build inputs.
      devShells = forAllSystems (
        system: pkgs: {
          default = pkgs.mkShell {
            packages = [
              pkgs.git
              (pkgs.python314.withPackages (ps: [
                ps.jinja2
                ps.pyyaml
              ]))
            ];
          };
        }
      );

      checks = forAllSystems (
        system: pkgs: {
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
          sshd-config =
            pkgs.runCommand "oqs-check-sshd-config"
              {
                buildInputs = [ pkgs.oqs-openssh ];
              }
              ''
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
          #
          # Which post-quantum name is at the head is a separate decision: the list
          # runs highest NIST security category first, so ssh-mldsa-87 and
          # mlkem1024nistp384-sha384 lead. See
          # docs/adr/0005-security-category-priority-order.md.
          pq-at-the-head = pkgs.runCommand "oqs-check-pq-head" { } ''
            mkdir -p $out
            cp ${sshdConfig} $out/sshd_config
            cp ${pkgs.writeText "ssh_config" sshConfigText} $out/ssh_config
            grep '^HostKeyAlgorithms \^ssh-mldsa-87' $out/sshd_config
            grep '^PubkeyAcceptedAlgorithms \^ssh-mldsa-87' $out/sshd_config
            grep '^KexAlgorithms \^mlkem1024nistp384-sha384' $out/sshd_config
            grep '^HostKeyAlgorithms \^ssh-mldsa-87' $out/ssh_config
            grep '^PubkeyAcceptedKeyTypes \^ssh-mldsa-87' $out/ssh_config
            grep '^KexAlgorithms \^mlkem1024nistp384-sha384' $out/ssh_config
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

          # gvfs hardcodes its ssh at compile time (-DSSH_PROGRAM in daemon/meson.build),
          # so the string lives inside libexec/.gvfsd-sftp-wrapped and nothing at runtime
          # can redirect it. Same failure as sshfs: stock ssh reads this module's
          # ssh_config, exits 255, and gvfs' sftp backend dies.
          gvfs-plain-client = pkgs.runCommand "oqs-check-gvfs-plain-client" { } ''
            fail() { echo "$1" >&2; exit 1; }
            W=${pkgs.gvfs}/libexec/.gvfsd-sftp-wrapped
            test -x "$W" || fail "no gvfs sftp wrapper"
            grep -qaF "${pkgs.oqs-openssh}/bin/ssh" "$W" \
              || fail "gvfs' sftp backend does not spawn the OQS client"
            if grep -ao '/nix/store/[a-z0-9]*-openssh[^/]*/bin/ssh' "$W" \
                 | grep -vF "${pkgs.oqs-openssh}/bin/ssh" | grep .; then
              echo "gvfs still spawns stock openssh" >&2
              exit 1
            fi
            touch $out
          '';

          # stockCompatibleClient: the client ssh_config has to survive stock OpenSSH's
          # parser, and the server sshd_config has to be unchanged. Both halves are
          # tested with the real binaries, not with a list of names.
          #
          # The last block asserts the opposite too: the default ssh_config must still
          # be one stock ssh refuses. If that ever stops being true, either the module
          # lost its post-quantum client list or nixpkgs' openssh gained the fork's
          # names — either way this record and the check need rewriting.
          stock-client-config =
            pkgs.runCommand "oqs-check-stock-client-config"
              {
                buildInputs = [
                  pkgs.openssh
                  pkgs.oqs-openssh
                ];
              }
              ''
                set -e
                STOCK=${pkgs.openssh}/bin/ssh
                FORK=${pkgs.oqs-openssh}/bin/ssh
                mkdir -p $out

                # The generated files include systemd's ssh_config.d drop-in by absolute
                # store path. ssh checks the owner of every file it reads, and inside the
                # build sandbox that store file is owned by neither the build user nor a
                # uid ssh accepts, so it fails with "Bad owner or permissions" before it
                # ever looks at an algorithm line. Drop only that Include, and assert it
                # was in the file we dropped it from.
                strip_include() {
                  grep -v '^Include ' "$1" > "$2"
                  grep -c '^Include ' "$1" > /dev/null
                }
                cp ${pkgs.writeText "stock-client-ssh_config" stockClientSshConfigText} stock_client_full
                cp ${pkgs.writeText "default-ssh_config" sshConfigText} default_full
                strip_include stock_client_full ssh_config
                strip_include default_full default_ssh_config
                cp stock_client_full $out/ssh_config.generated
                cp default_full $out/ssh_config.default

                # 1. stock 10.6p2 parses the stock-compatible client file.
                $STOCK -F ssh_config -o BatchMode=yes -G somehost > $out/stock-G.txt 2> stock.err
                if grep -E 'Bad|Unsupported|terminating' stock.err; then
                  echo "stock openssh rejected the generated ssh_config" >&2
                  exit 1
                fi
                grep '^kexalgorithms mlkem768x25519-sha256,' $out/stock-G.txt
                grep '^hostkeyalgorithms ssh-ed25519,' $out/stock-G.txt

                # The leak test reads the file, not `ssh -G`. -G resolves the whole
                # effective config, and stock 10.6p2's own defaults contain
                # ssh-mldsa44-ed25519 and ~/.ssh/id_mldsa44_ed25519 — its names, not
                # ours. Grepping -G output for "mldsa" fails on a correct file.
                if grep -nE 'mldsa|falcon|mayo|slhdsa|@openquantumsafe\.org|@amazon\.com' ssh_config; then
                  echo "a fork-only name leaked into the stock-compatible ssh_config" >&2
                  exit 1
                fi

                # 2. the fork reads the same file, and still puts post-quantum KEX first.
                $FORK -F ssh_config -o BatchMode=yes -G somehost > $out/fork-G.txt 2> fork.err
                if grep -E 'Bad|Unsupported|terminating' fork.err; then
                  echo "the fork rejected its own stock-compatible ssh_config" >&2
                  exit 1
                fi
                grep '^kexalgorithms mlkem768x25519-sha256,' $out/fork-G.txt

                # 3. the server side did not move: post-quantum first, 27 host keys.
                grep '^HostKeyAlgorithms \^ssh-mldsa-87' ${stockClientSshdConfig}
                grep '^KexAlgorithms \^mlkem1024nistp384-sha384' ${stockClientSshdConfig}
                n=$(grep -c '^HostKey /etc/ssh/ssh_host_' ${stockClientSshdConfig})
                if [ "$n" -lt 27 ]; then
                  echo "stock-compatible host has only $n host keys" >&2
                  exit 1
                fi
                echo "$n" > $out/host-key-count

                # 4. the default client file is still fork-only.
                if $STOCK -F default_ssh_config -o BatchMode=yes -G somehost > /dev/null 2>refused.err; then
                  echo "stock openssh now parses the fork-only ssh_config — this check is stale" >&2
                  exit 1
                fi
                grep -E 'Bad key types|Unsupported KEX algorithm' refused.err > $out/stock-refuses-default.txt
                touch $out
              '';

          # The priority order is a decision, so it gets a check rather than a comment:
          # both lists run highest NIST security category first. The category numbers
          # are computed here, in Nix, and handed to the shell as data — a runCommand
          # sandbox has no nix and no store database to ask.
          #
          # Two things are asserted. That the lists are still sorted descending, so a
          # later edit cannot quietly put a category-2 scheme above a category-5 one.
          # And that every name the module writes is a name the fork implements: a wire
          # name sshd does not know becomes a host key it drops without saying so, which
          # is how the composite key on freedom ended up unused.
          priority-order =
            pkgs.runCommand "oqs-check-priority-order"
              {
                buildInputs = [ pkgs.oqs-openssh ];
              }
              ''
                set -e
                mkdir -p $out

                # Signature categories, in proposal order. Must be non-increasing, head 5.
                prev=99
                for l in ${signatureLevelsText}; do
                  if [ "$l" -gt "$prev" ]; then
                    echo "signature order breaks: category $l after category $prev" >&2
                    exit 1
                  fi
                  prev=$l
                done
                head=$(echo ${signatureLevelsText} | cut -d' ' -f1)
                if [ "$head" != 5 ]; then
                  echo "signature list heads at category $head, expected 5" >&2
                  exit 1
                fi
                echo "${signatureLevelsText}" > $out/signature-levels

                # Key exchange categories, same rule.
                prev=99
                for l in ${kexLevelsText}; do
                  if [ "$l" -gt "$prev" ]; then
                    echo "kex order breaks: category $l after category $prev" >&2
                    exit 1
                  fi
                  prev=$l
                done
                head=$(echo ${kexLevelsText} | cut -d' ' -f1)
                if [ "$head" != 5 ]; then
                  echo "kex list heads at category $head, expected 5" >&2
                  exit 1
                fi
                echo "${kexLevelsText}" > $out/kex-levels

                # Ground truth against the built fork: every name in the inventory has to be
                # one the fork implements, as a host key algorithm or a kex algorithm.
                ssh -Q key > fork-key.txt
                ssh -Q kex > fork-kex.txt
                bad=0
                while read -r name; do
                  [ -n "$name" ] || continue
                  grep -qxF "$name" fork-key.txt && continue
                  grep -qxF "$name" fork-kex.txt && continue
                  echo "the fork does not implement: $name" >&2
                  bad=1
                done < ${pkgs.writeText "algorithm-names" algorithmNamesText}
                if [ "$bad" -ne 0 ]; then exit 1; fi

                # The head lines of the generated sshd_config have to start with the
                # category-5 names, not merely contain them.
                grep '^HostKeyAlgorithms \^ssh-mldsa-87,' ${sshdConfig}
                grep '^KexAlgorithms \^mlkem1024nistp384-sha384,' ${sshdConfig}
                touch $out
              '';

          # A classic ed25519 and rsa host key have to stay in the list, or a client
          # that is not running this fork gets "kex: host key algorithm: (no match)".
          classic-host-keys = pkgs.runCommand "oqs-check-classic-host-keys" { } ''
            grep -x 'HostKey /etc/ssh/ssh_host_ed25519_key' ${sshdConfig}
            grep -x 'HostKey /etc/ssh/ssh_host_rsa_key' ${sshdConfig}
            touch $out
          '';

          # The selection reproduces the shipped fork, and a fork generated from the
          # selection is the shipped fork, name for name and in the same order. This is
          # the check that makes lib/selection.nix load-bearing instead of decorative:
          # it builds the fork a second time, from the generate.yml the selection
          # renders, and compares the two binaries' own algorithm lists.
          selection = pkgs.callPackage ./checks/selection.nix { };

          # A selection that is not the default one changes the package the module
          # installs, so the config cannot name a key type the build does not have.
          # The case it tests is the one that bit freedom: a composite host key
          # configured but never generated.
          selection-package = pkgs.callPackage ./checks/selection-package.nix {
            inherit selectionConfig;
          };

          # The 26-key-type ceiling has to fail at eval, naming the signature, instead
          # of failing in ssh-keyscan.c with "duplicate case value" after a full
          # dependency build. overCeilingGuard is computed above, in Nix, because a
          # runCommand sandbox has no nix to ask.
          # toString on a Nix Boolean is the empty string, not "true"/"false" — so the
          # boolean is converted here, in Nix, rather than in the shell.
          selection-ceiling = pkgs.runCommand "oqs-check-selection-ceiling" { } ''
            mkdir -p $out
            # guardFired is "true" only when the selection threw, which is the pass.
            if [ "${if overCeilingGuard.success then "false" else "true"}" != "true" ]; then
              echo "a 30-key-type selection did NOT trip the 26-key-type ceiling guard" >&2
              exit 1
            fi
            echo "30 generated key types refused at eval time" > $out/ceiling-guard.txt
            touch $out
          '';
        }
      );
    };
}
