{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};

      buildDeps = with pkgs; [
        cmake ninja ccache pkg-config clang clang-tools
      ];

      libDeps = with pkgs; [
        sqlite
        nlohmann_json
      ];

      runDeps = with pkgs; [
        kismet
        sqlite  # kismetdb_* tools
      ];

    in {
      devShells.${system}.default = pkgs.mkShell {
        name = "wids-env";
        packages = buildDeps ++ libDeps ++ runDeps;

        shellHook = ''
          export PKG_CONFIG_PATH="${pkgs.lib.makeSearchPathOutput "dev" "lib/pkgconfig" libDeps}:$PKG_CONFIG_PATH"
          export LD_LIBRARY_PATH="${pkgs.lib.makeLibraryPath libDeps}:$LD_LIBRARY_PATH"
          export CC="clang"
          export CXX="clang++"
          echo "wids dev shell — kismet $(kismet --version 2>&1 | head -1)"
        '';
      };
    };
}
