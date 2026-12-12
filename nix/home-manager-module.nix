# Home Manager module: installs only the ClamUI GUI for one user. Protected
# settings need the polkit policy, which only the NixOS module installs.
{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.programs.clamui;
in
{
  options.programs.clamui = {
    enable = lib.mkEnableOption "the ClamUI desktop interface";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.clamui;
      defaultText = lib.literalExpression "clamui.packages.\${system}.clamui";
      description = "The ClamUI package.";
    };
  };

  config = lib.mkIf cfg.enable {
    home.packages = [ cfg.package ];
  };
}
