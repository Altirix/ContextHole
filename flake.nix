{
  description = "ContextHole: a honeypot for AI attack agents";

  inputs.nixpkgs.url = "github:nixos/nixpkgs/nixos-26.11";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      version = "0.2.0"; # the release that this code is, or comes after
    in
    {
      packages = forAllSystems (pkgs: rec {
        contexthole = pkgs.callPackage ./nix/package.nix { inherit version; };
        default = contexthole;
      });

      nixosModules.default =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/module.nix ];
          services.contexthole.package =
            lib.mkDefault
              self.packages.${pkgs.stdenv.hostPlatform.system}.contexthole;
        };

      # `nix flake check` builds the package and tries the service in VMs. The Go tests run apart from it.
      checks = forAllSystems (pkgs: {
        inherit (self.packages.${pkgs.stdenv.hostPlatform.system}) contexthole;
        vm = import ./nix/vm-test.nix {
          inherit pkgs;
          module = self.nixosModules.default;
        };
        apart = import ./nix/apart-test.nix {
          inherit pkgs;
          module = self.nixosModules.default;
        };
      });
    };
}
