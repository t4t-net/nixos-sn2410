{
  description = "NixOS hardware support module and out-of-tree platform modules for Mellanox/NVIDIA SN2410 switches";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      lib = nixpkgs.lib;
      linuxSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forLinuxSystems = f: lib.genAttrs linuxSystems (system: f nixpkgs.legacyPackages.${system});

      checkMlxModules =
        pkgs: name: kernelPackages:
        let
          drv = pkgs.callPackage ./pkgs/mlx-modules.nix {
            inherit (kernelPackages) kernel kernelModuleMakeFlags;
          };
        in
        pkgs.runCommand "check-${name}" { } ''
          shopt -s nullglob
          moddir="${drv}/lib/modules/${kernelPackages.kernel.modDirVersion}/extra"
          test -d "$moddir"
          for mod in ${lib.escapeShellArgs drv.expectedModules}; do
            matches=( "$moddir/''${mod}.ko" "$moddir/''${mod}.ko.xz" "$moddir/''${mod}.ko.zst" "$moddir/''${mod}.ko.gz" )
            if [ "''${#matches[@]}" -lt 1 ]; then
              echo "missing expected kernel module: $mod in $moddir" >&2
              ls -la "$moddir" >&2
              exit 1
            fi
          done
          touch "$out"
        '';

      evalTcFlower =
        system: moduleCfg:
        lib.nixosSystem {
          inherit system;
          modules = [
            self.nixosModules.tc-flower
            {
              system.stateVersion = "26.11";
              boot.loader.grub.enable = false;
              fileSystems."/" = {
                device = "none";
                fsType = "tmpfs";
              };
            }
            moduleCfg
          ];
        };

      failedAssertions =
        eval: map (a: a.message) (builtins.filter (a: !a.assertion) eval.config.assertions);
    in
    {
      nixosModules = {
        sn2410 = import ./modules/sn2410.nix;
        tc-flower = import ./modules/tc-flower.nix;
        default = self.nixosModules.sn2410;
      };

      overlays.default =
        final: prev:
        {
          tc-flower-ctl = final.callPackage ./pkgs/tc-flower-ctl { };
        }
        // prev.lib.optionalAttrs (prev.stdenv.hostPlatform.system == "x86_64-linux") {
          mlx-modules = final.callPackage ./pkgs/mlx-modules.nix { };
        };

      packages = forLinuxSystems (
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
        in
        {
          tc-flower-ctl = pkgs.callPackage ./pkgs/tc-flower-ctl { };
        }
        // lib.optionalAttrs (system == "x86_64-linux") {
          mlx-modules = pkgs.callPackage ./pkgs/mlx-modules.nix { };
          default = self.packages.${system}.mlx-modules;
        }
        // lib.optionalAttrs (system != "x86_64-linux") {
          default = self.packages.${system}.tc-flower-ctl;
        }
      );

      checks = forLinuxSystems (
        pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;

          tcFlowerTextfileEval = evalTcFlower system {
            networking.tcFlower = {
              enable = true;
              metrics = {
                enable = true;
                mode = "textfile";
                interval = "15s";
                includePrefLabel = true;
              };
              blocks = {
                uplink = {
                  id = 22;
                  direction = "ingress";
                  interfaces = [
                    "swp1"
                    "swp2"
                  ];
                  rules = [
                    {
                      name = "drop-node-exporter";
                      protocol = "ip";
                      match = {
                        ipProto = "tcp";
                        dstPort = 9100;
                      };
                      action = "drop";
                    }
                    {
                      name = "police-then-drop";
                      protocol = "ip";
                      chain = 1;
                      pref = 100;
                      match.ipProto = "icmp";
                      action = {
                        police = {
                          rate = "10mbit";
                          burst = "256k";
                          conformExceed = "drop/pipe";
                        };
                        verdict = "drop";
                      };
                    }
                  ];
                };
                egress = {
                  id = 23;
                  direction = "egress";
                  interfaces = [ "swp1" ];
                  rules = [
                    {
                      name = "drop-v200";
                      protocol = "802.1q";
                      match = {
                        vlanId = 200;
                        vlanEthtype = "ipv4";
                        dstIp = "10.0.0.0/8";
                      };
                      action = "drop";
                    }
                  ];
                };
              };
            };
          };

          sn2410Eval = lib.nixosSystem {
            system = "x86_64-linux";
            modules = [
              self.nixosModules.sn2410
              {
                system.stateVersion = "26.11";
                boot.loader.grub.enable = true;
                boot.loader.grub.device = "nodev";
                fileSystems."/" = {
                  device = "none";
                  fsType = "tmpfs";
                };
                networking.tcFlower = {
                  enable = true;
                  metrics = {
                    enable = true;
                    mode = "http";
                    listenAddress = "127.0.0.1";
                    port = 9942;
                  };
                  blocks.uplink = {
                    id = 22;
                    interfaces = [ "swp1" ];
                    rules = [
                      {
                        name = "drop-telnet";
                        match = {
                          ipProto = "tcp";
                          dstPort = 23;
                        };
                        action = "drop";
                      }
                    ];
                  };
                };
              }
            ];
          };

          assertionCases = [
            {
              name = "duplicate-block-ids";
              expected = "duplicate TC block IDs";
              eval = evalTcFlower system {
                networking.tcFlower = {
                  enable = true;
                  blocks.a = {
                    id = 22;
                    interfaces = [ "swp1" ];
                  };
                  blocks.b = {
                    id = 22;
                    interfaces = [ "swp2" ];
                  };
                };
              };
            }
            {
              name = "empty-interfaces";
              expected = "at least one interface";
              eval = evalTcFlower system {
                networking.tcFlower = {
                  enable = true;
                  blocks.a = {
                    id = 22;
                    interfaces = [ ];
                  };
                };
              };
            }
            {
              name = "multiple-ingress-blocks-per-iface";
              expected = "at most one ingress block";
              eval = evalTcFlower system {
                networking.tcFlower = {
                  enable = true;
                  blocks.a = {
                    id = 22;
                    interfaces = [ "swp1" ];
                  };
                  blocks.b = {
                    id = 23;
                    interfaces = [ "swp1" ];
                  };
                };
              };
            }
            {
              name = "skipSw-and-skipHw";
              expected = "cannot set both skipSw and skipHw";
              eval = evalTcFlower system {
                networking.tcFlower = {
                  enable = true;
                  blocks.a = {
                    id = 22;
                    interfaces = [ "swp1" ];
                    rules = [
                      {
                        skipSw = true;
                        skipHw = true;
                        action = "drop";
                      }
                    ];
                  };
                };
              };
            }
            {
              name = "empty-action";
              expected = "at least one action";
              eval = evalTcFlower system {
                networking.tcFlower = {
                  enable = true;
                  blocks.a = {
                    id = 22;
                    interfaces = [ "swp1" ];
                    rules = [ { action = { }; } ];
                  };
                };
              };
            }
            {
              name = "duplicate-chain-pref";
              expected = "duplicate (chain, pref)";
              eval = evalTcFlower system {
                networking.tcFlower = {
                  enable = true;
                  blocks.a = {
                    id = 22;
                    interfaces = [ "swp1" ];
                    rules = [
                      {
                        name = "r1";
                        pref = 100;
                        action = "drop";
                      }
                      {
                        name = "r2";
                        pref = 100;
                        action = "drop";
                      }
                    ];
                  };
                };
              };
            }
            {
              name = "duplicate-rule-name";
              expected = "duplicate rule name";
              eval = evalTcFlower system {
                networking.tcFlower = {
                  enable = true;
                  blocks.a = {
                    id = 22;
                    interfaces = [ "swp1" ];
                    rules = [
                      {
                        name = "same";
                        action = "drop";
                      }
                      {
                        name = "same";
                        action = "drop";
                      }
                    ];
                  };
                };
              };
            }
            {
              name = "newline-in-token";
              expected = "must not contain newlines";
              eval = evalTcFlower system {
                networking.tcFlower = {
                  enable = true;
                  blocks.a = {
                    id = 22;
                    interfaces = [ "swp1" ];
                    rules = [
                      {
                        match.extra = [ "bad\ntoken" ];
                        action = "drop";
                      }
                    ];
                  };
                };
              };
            }
            {
              name = "invalid-interval";
              expected = "positive duration";
              eval = evalTcFlower system {
                networking.tcFlower = {
                  enable = true;
                  metrics = {
                    enable = true;
                    mode = "textfile";
                    interval = "0s";
                  };
                  blocks.a = {
                    id = 22;
                    interfaces = [ "swp1" ];
                  };
                };
              };
            }
          ];
        in
        {
          tc-flower-ctl = self.packages.${system}.tc-flower-ctl;

          nixos-tc-flower-eval = pkgs.runCommand "check-nixos-tc-flower-eval" { } ''
            test ${lib.escapeShellArg (toString (builtins.length (failedAssertions tcFlowerTextfileEval)))} -eq 0
            test ${lib.escapeShellArg (toString (builtins.length tcFlowerTextfileEval.config.warnings))} -eq 0
            test ${lib.escapeShellArg (if tcFlowerTextfileEval.config.systemd.services.tc-flower.reloadIfChanged then "1" else "0")} -eq 1
            echo ${lib.escapeShellArg tcFlowerTextfileEval.config.systemd.services.tc-flower.serviceConfig.ExecReload} | grep -q "apply"
            echo ${lib.escapeShellArg tcFlowerTextfileEval.config.systemd.services.tc-flower-metrics.serviceConfig.ExecStart} | grep -q "export-textfile"
            echo ${lib.escapeShellArg tcFlowerTextfileEval.config.systemd.services.tc-flower-metrics.serviceConfig.ExecStart} | grep -q -- "--include-pref-label"
            touch "$out"
          '';

          nixos-tc-flower-assertions = pkgs.runCommand "check-nixos-tc-flower-assertions" { } ''
            ${lib.concatMapStringsSep "\n" (
              c:
              let
                msgs = failedAssertions c.eval;
                matched = lib.any (m: lib.hasInfix c.expected m) msgs;
              in
              ''
                if [ ${if matched then "1" else "0"} -ne 1 ]; then
                  printf 'assertion check %s did not trigger expected substring %s (got: %s)\n' \
                    ${lib.escapeShellArg c.name} \
                    ${lib.escapeShellArg c.expected} \
                    ${lib.escapeShellArg (builtins.toJSON msgs)} >&2
                  exit 1
                fi
              ''
            ) assertionCases}
            touch "$out"
          '';
        }
        // lib.optionalAttrs (system == "x86_64-linux") {
          mlx-modules-default = checkMlxModules pkgs "mlx-modules-default" pkgs.linuxPackages;
          mlx-modules-latest = checkMlxModules pkgs "mlx-modules-latest" pkgs.linuxPackages_latest;

          nixos-sn2410-eval = pkgs.runCommand "check-nixos-sn2410-eval" { } ''
            test ${lib.escapeShellArg (toString (builtins.length (failedAssertions sn2410Eval)))} -eq 0
            test ${lib.escapeShellArg (toString (builtins.length sn2410Eval.config.warnings))} -eq 0
            # Realize helper scripts so writeShellApplication runs shellcheck on them.
            test -x ${lib.escapeShellArg sn2410Eval.config.systemd.services.sn2410-fancontrol.serviceConfig.ExecStart}
            test -x ${lib.escapeShellArg sn2410Eval.config.systemd.services.sn2410-devlink-policer.serviceConfig.ExecStart}
            echo ${lib.escapeShellArg (lib.concatStringsSep " " sn2410Eval.config.boot.kernelParams)} | grep -q "net.ifnames=0"
            echo ${lib.escapeShellArg sn2410Eval.config.systemd.services.tc-flower-metrics.serviceConfig.ExecStart} | grep -q "export-http"
            touch "$out"
          '';
        }
      );
    };
}
