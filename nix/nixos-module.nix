# NixOS module: installs ClamUI system-wide so polkit finds the policy for
# its privileged helper. ClamAV itself stays under services.clamav, which
# ClamUI shows read-only.
{ self }:
{
  config,
  options,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.programs.clamui;
in
{
  options.programs.clamui = {
    enable = lib.mkEnableOption "ClamUI with its privileged helper and polkit policy";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.clamui;
      defaultText = lib.literalExpression "clamui.packages.\${system}.clamui";
      description = "The ClamUI package. Its GUI only runs the helper from this same package.";
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        environment.systemPackages = [
          cfg.package
          (config.services.clamav.package or pkgs.clamav)
        ];
        security.polkit.enable = true;
      }
      # Since NixOS 26.11 the setuid pkexec wrapper is opt-in. ClamUI needs
      # /run/wrappers/bin/pkexec for its helper but leaves that decision to
      # the system configuration (desktops like GNOME already enable it).
      (lib.optionalAttrs (options.security.polkit ? enablePkexecWrapper) {
        warnings = lib.optional (!config.security.polkit.enablePkexecWrapper) ''
          programs.clamui: security.polkit.enablePkexecWrapper is off, so ClamUI
          cannot run its privileged helper or other actions through pkexec.
          Set it to true to use them.
        '';
      })
    ]
  );
}
