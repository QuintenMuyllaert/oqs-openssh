# NixOS module that only installs the package overlay.
#
# Import this instead of ./default.nix when you want the oqs-openssh package available
# but want to wire services.openssh / programs.ssh yourself. ./default.nix imports it.
{
  config,
  lib,
  pkgs,
  ...
}:
{
  nixpkgs.overlays = [
    (import ../overlay.nix)
  ];
}
