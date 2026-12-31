{
  description = "intents_module: Sandboxed cross-app intent router & consent broker on logos-sdk-cpp";

  inputs = {
    logos-sdk-common.url = "github:logos-co/logos-sdk-common/c38d1503e55884950caa6f3179025ba713ceba78";
    logos-sdk-cpp = {
      url = "github:logos-co/logos-sdk-cpp/422a209334037a56de621353bf86f603606f3fc7";
      inputs.logos-sdk-common.follows = "logos-sdk-common";
    };
    nixpkgs.follows = "logos-sdk-common/nixpkgs";
  };

  outputs =
    {
      self,
      nixpkgs,
      logos-sdk-common,
      logos-sdk-cpp,
    }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: lib.genAttrs systems f;

      perSystem =
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
          ext = if isDarwin then "dylib" else "so";
          expExt = if isDarwin then "exp" else "map";
          stdenv = if isDarwin then pkgs.llvmPackages_21.stdenv else pkgs.gcc15Stdenv;

          lcnCommon = logos-sdk-common.packages.${system}.lcn-common;
          lcnConform = logos-sdk-common.packages.${system}.lcn-conform;
          logosSdkCpp = logos-sdk-cpp.packages.${system}.logos-sdk-cpp;

          # 1. Describe `contracts/intents_module.cddl`, verify with `lcn-common describe --check`,
          #    and render C++20 provider & client bindings.
          generated = pkgs.runCommand "intents-module-generated"
            {
              nativeBuildInputs = [
                lcnCommon
                logosSdkCpp
                pkgs.python3
              ];
            }
            ''
              set -euo pipefail
              mkdir -p $out

              lcn-common describe \
                --out:$out \
                --configuration:${./contracts/intents_config.cddl} \
                --configuration-root:${configRoot} \
                ${./contracts/intents_module.cddl}

              lcn-common describe \
                --check \
                --out:$out \
                --configuration:${./contracts/intents_config.cddl} \
                --configuration-root:${configRoot} \
                ${./contracts/intents_module.cddl}

              logos-cpp-gen render $out/intents_module.lcnbd --out:$out
              logos-cpp-gen client $out/intents_module.lcnbd --out:$out

              python3 - "$out/intents_module_types.h" "LOGOS_DOCUMENT_intents_ROOT" "$out/intents_module.root" <<'PY'
              import re, sys
              text = open(sys.argv[1]).read()
              prefix = sys.argv[2]
              words = [re.search(rf"#define {prefix}_{i} 0x([0-9a-fA-F]+)ULL", text).group(1).zfill(16) for i in range(4)]
              open(sys.argv[3], "w").write("".join(words).lower())
              PY

              test -s $out/intents_module.lcnbd
              test -s $out/intents_module.hpp
              test -s $out/intents_module_module.cpp
              test -s $out/intents_module.${expExt}
              test -s $out/intents_module.root
            '';

          # 2. Build `liblogos_intents_module.{so,dylib}` via `mkLogosCppModule`
          #    (automatically runs `logos-module-check --lang cpp --placement direct` in checkPhase
          #    and generates `passthru.conformCheck` via `lcn-conform`).
          moduleLib = logos-sdk-cpp.lib.mkLogosCppModule {
            inherit system stdenv;
            pname = "logos-intents-module";
            version = "0.1.0";
            src = ./.;
            moduleName = "intents_module";
            libName = "logos_intents_module";
            exportsFile = "${generated}/intents_module.${expExt}";
            descFile = "${generated}/intents_module.lcnbd";
            placement = "direct";
            sharedRuntime = false;
            extraNativeBuildInputs = [ pkgs.nlohmann_json ];
            cmakeFlags = [
              "-DLOGOS_GENERATED_DIR=${generated}"
            ];
            # [G985] The module declares a configuration, so `lcn-conform` needs one to init it:
            # `conformCheck` below passes it, as logos-sdk-cpp's own c3.nix does for its tuner.
            runConform = false;
          };

          buildTestBin = ''
            c++ -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -pthread \
              -I${./src} \
              -I${logosSdkCpp}/include \
              -I${generated} \
              -I${pkgs.nlohmann_json}/include \
              -o test_lcn_intents \
              ${./tests/test_lcn_intents.cpp} \
              ${./src/lcn_intents_engine.cpp} \
              ${./src/intent_rules.cpp} \
              ${lib.optionalString (!isDarwin) "-ldl"}
          '';

          # [G985] `lcn-conform check` with a valid configuration input, which the test binary
          # prints (`--print-config`).
          conformCheck = stdenv.mkDerivation {
            name = "logos-intents-module-conform";
            dontUnpack = true;
            buildPhase = ''
              set -eo pipefail
              ${buildTestBin}
              cfg=$(./test_lcn_intents --print-config)
              test -n "$cfg"
              ${lcnConform}/bin/lcn-conform check \
                "${moduleLib}/lib/liblogos_intents_module.${ext}" \
                --module:intents_module \
                --desc:${generated}/intents_module.lcnbd \
                --config:$cfg \
                | tee report.txt
              ! grep -q '^\[FAIL\]' report.txt
              grep -q '^\[PASS\] init' report.txt
            '';
            installPhase = ''
              mkdir -p $out
              cp report.txt $out/
            '';
          };

          # 3. C++20 unit + C ABI contract + typed CBOR event test suite
          unitAndContractTests = stdenv.mkDerivation {
            name = "intents-module-tests";
            dontUnpack = true;
            buildPhase = ''
              set -eo pipefail
              ${buildTestBin}
              ./test_lcn_intents "${moduleLib}/lib/liblogos_intents_module.${ext}" | tee report.txt
              grep -q 'INTENTS_MODULE_TESTS_OK' report.txt
            '';
            installPhase = ''
              mkdir -p $out
              cp report.txt $out/
            '';
          };

          # [G985] The configuration declaration (CONFIG §2) a deployment writes into this module's
          # `modules` entry, made from the roots `lcn-common describe` computed above.
          configRoot = "intents_config.config";
          configDeclaration = pkgs.runCommand "intents-module-configuration-declaration"
            {
              nativeBuildInputs = [ stdenv.cc ];
            }
            ''
              set -euo pipefail
              c++ -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror \
                -I${logosSdkCpp}/include \
                -I${generated} \
                -o config_declaration \
                ${./tools/config_declaration.cpp}
              mkdir -p $out/share/logos-core
              ./config_declaration ${./contracts/intents_config.cddl} ${configRoot} \
                $out/share/logos-core/configuration-declaration.cbor
              test -s $out/share/logos-core/configuration-declaration.cbor
            '';

          # 4. Packaged module output
          intents-module = pkgs.runCommand "intents-module"
            {
              passthru = {
                inherit
                  moduleLib
                  generated
                  unitAndContractTests
                  conformCheck
                  ;
              };
              meta = {
                description = "Sandboxed cross-app intent router & consent broker (Logos Core Team)";
                license = lib.licenses.mit;
              };
            }
            ''
              set -euo pipefail
              mkdir -p $out/lib $out/contracts
              cp ${moduleLib}/lib/liblogos_intents_module.${ext} $out/lib/
              cp ${./contracts/intents_module.cddl} $out/contracts/intents_module.cddl
              cp ${generated}/intents_module.lcnbd $out/intents_module.lcnbd
              cp ${generated}/intents_module.root $out/intents_module.root
              cp ${./contracts/intents_config.cddl} $out/contracts/intents_config.cddl
              mkdir -p $out/share/logos-core
              cp ${configDeclaration}/share/logos-core/configuration-declaration.cbor \
                $out/share/logos-core/configuration-declaration.cbor
            '';

          # 5. The module as a DLL for x86_64 Windows, and its tests, built on x86_64 Linux with the compiler of
          #    `windowsPkgs`: the package that the module goes into gives its own set. `logos-module-check` reads the
          #    DLL here. The tests run on a Windows machine (tests/windows/run-tests.ps1).
          windowsFor =
            { windowsPkgs }:
            rec {
              moduleLib = logos-sdk-cpp.lib.mkLogosCppModule {
                inherit system windowsPkgs;
                pname = "logos-intents-module-windows";
                version = "0.1.0";
                src = ./.;
                moduleName = "intents_module";
                libName = "logos_intents_module";
                exportsFile = "${generated}/intents_module.map";
                cmakeFlags = [
                  "-DLOGOS_GENERATED_DIR=${generated}"
                  "-Dnlohmann_json_DIR=${pkgs.nlohmann_json}/share/cmake/nlohmann_json"
                ];
              };
              # As `intents-module`: the files beside the library are the same on every system.
              intents-module = pkgs.runCommand "intents-module-windows" { } ''
                mkdir -p $out/lib
                for each in ${self.packages.${system}.intents-module}/*; do
                  [ "$(basename "$each")" = lib ] || cp -r "$each" $out/
                done
                cp ${moduleLib}/lib/liblogos_intents_module.dll $out/lib/
              '';
              tests = windowsPkgs.stdenv.mkDerivation {
                name = "intents-module-tests-windows";
                dontUnpack = true;
                buildPhase = ''
                  runHook preBuild
                  $CXX -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -static \
                    -I${./tests/windows} \
                    -I${./src} \
                    -I${logosSdkCpp}/include \
                    -I${generated} \
                    -I${pkgs.nlohmann_json}/include \
                    -o test_lcn_intents.exe \
                    ${./tests/test_lcn_intents.cpp} \
                    ${./src/lcn_intents_engine.cpp} \
                    ${./src/intent_rules.cpp} \
                    -lbcrypt
                  runHook postBuild
                '';
                installPhase = ''
                  mkdir -p $out
                  cp test_lcn_intents.exe ${moduleLib}/lib/liblogos_intents_module.dll ${./tests/windows/run-tests.ps1} $out/
                  mv $out/*run-tests.ps1 $out/run-tests.ps1
                '';
              };
            };
          onWindows = windowsFor { windowsPkgs = pkgs.pkgsCross.ucrt64; };
          buildsForWindows = system == "x86_64-linux";
        in
        {
          lib = lib.optionalAttrs buildsForWindows { inherit windowsFor; };
          packages = {
            inherit intents-module;
            default = intents-module;
          }
          // lib.optionalAttrs buildsForWindows {
            intents-module-windows = onWindows.intents-module;
            intents-module-tests-windows = onWindows.tests;
          };
          checks = {
            describe-check = generated;
            logos-module-check = moduleLib;
            lcn-conform = conformCheck;
            unit-and-contract-tests = unitAndContractTests;
            configuration-declaration = configDeclaration;
          };
          devShells.default = pkgs.mkShell {
            packages = [
              pkgs.cmake
              pkgs.python3
              pkgs.nlohmann_json
              lcnCommon
              lcnConform
              logosSdkCpp
            ];
          };
        };

      bySystem = forAllSystems perSystem;
    in
    {
      lib = forAllSystems (s: bySystem.${s}.lib);
      packages = forAllSystems (s: bySystem.${s}.packages);
      checks = forAllSystems (s: bySystem.${s}.checks);
      devShells = forAllSystems (s: bySystem.${s}.devShells);
    };
}
