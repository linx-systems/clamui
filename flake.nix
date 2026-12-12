{
  description = "ClamUI, a desktop interface for the ClamAV antivirus tools";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        clamui = pkgs.callPackage ./nix/package.nix { };
        default = clamui;
      });

      overlays.default = final: _prev: {
        clamui = final.callPackage ./nix/package.nix { };
      };

      nixosModules = rec {
        clamui = import ./nix/nixos-module.nix { inherit self; };
        default = clamui;
      };

      homeManagerModules = rec {
        clamui = import ./nix/home-manager-module.nix { inherit self; };
        default = clamui;
      };

      checks = forAllSystems (pkgs: {
        clamui = self.packages.${pkgs.stdenv.hostPlatform.system}.clamui;
        nixos = pkgs.testers.runNixOSTest (import ./nix/tests/nixos.nix { inherit self; });
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
