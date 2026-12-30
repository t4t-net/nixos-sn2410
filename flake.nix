{
  description = "NixOS hardware support module and out-of-tree platform modules for Mellanox/NVIDIA SN2410 switches";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
    in
    {
      nixosModules = {
        sn2410 = import ./modules/sn2410.nix;
        tc-flower = import ./modules/tc-flower.nix;
        default = self.nixosModules.sn2410;
      };

      overlays.default =
        final: prev:
        prev.lib.optionalAttrs (prev.stdenv.hostPlatform.system == "x86_64-linux") {
          mlx-modules = final.callPackage ./pkgs/mlx-modules.nix { };
        };

      packages.${system} = {
        mlx-modules = pkgs.callPackage ./pkgs/mlx-modules.nix { };
        default = self.packages.${system}.mlx-modules;
      };
    };
}
