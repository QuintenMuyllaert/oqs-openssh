# What liboqs does the nixpkgs this flake pins actually carry? The fork builds
# against pkgs.liboqs, so this decides whether HQC, Classic McEliece and NTRU are
# linkable at all. Read as data, not typed.
let
  pkgs = import (builtins.getFlake "github:NixOS/nixpkgs/nixos-unstable") {
    system = "x86_64-linux";
  };
in
builtins.concatStringsSep "\n" [
  "liboqs name: ${pkgs.liboqs.pname or pkgs.liboqs.name}"
  "liboqs version: ${pkgs.liboqs.version}"
  "openssl version: ${pkgs.openssl.version}"
  "openssh version: ${pkgs.openssh.version}"
]
