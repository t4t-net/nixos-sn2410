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

      evalModule =
        system: mod: moduleCfg:
        lib.nixosSystem {
          inherit system;
          modules = [
            mod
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

      evalTcFlower = system: evalModule system self.nixosModules.tc-flower;
      evalSn2410 = evalModule "x86_64-linux" self.nixosModules.sn2410;

      failedAssertions =
        eval: map (a: a.message) (builtins.filter (a: !a.assertion) eval.config.assertions);

      mkAssertionCheck =
        pkgs: checkName: cases:
        pkgs.runCommand checkName { } ''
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
          ) cases}
          touch "$out"
        '';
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

          tcFlowerAssertionCases = [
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
              name = "whitespace-in-token";
              expected = "contain no whitespace";
              eval = evalTcFlower system {
                networking.tcFlower = {
                  enable = true;
                  blocks.a = {
                    id = 22;
                    interfaces = [ "swp1" ];
                    rules = [
                      {
                        match.extra = [ "ct_state +est" ];
                        action = "drop";
                      }
                    ];
                  };
                };
              };
            }
            {
              name = "vlan-on-non-vlan-proto";
              expected = "require protocol";
              eval = evalTcFlower system {
                networking.tcFlower = {
                  enable = true;
                  blocks.a = {
                    id = 22;
                    interfaces = [ "swp1" ];
                    rules = [
                      {
                        protocol = "ip";
                        match.vlanId = 100;
                        action = "drop";
                      }
                    ];
                  };
                };
              };
            }
            {
              name = "port-without-ip-proto";
              expected = "require match.ipProto";
              eval = evalTcFlower system {
                networking.tcFlower = {
                  enable = true;
                  blocks.a = {
                    id = 22;
                    interfaces = [ "swp1" ];
                    rules = [
                      {
                        match.dstPort = 443;
                        action = "drop";
                      }
                    ];
                  };
                };
              };
            }
            {
              name = "tcp-flags-without-tcp";
              expected = "requires match.ipProto";
              eval = evalTcFlower system {
                networking.tcFlower = {
                  enable = true;
                  blocks.a = {
                    id = 22;
                    interfaces = [ "swp1" ];
                    rules = [
                      {
                        match = {
                          ipProto = "udp";
                          tcpFlags = "syn/syn";
                        };
                        action = "drop";
                      }
                    ];
                  };
                };
              };
            }
            {
              name = "sub-100ms-interval";
              expected = "at least 100ms";
              eval = evalTcFlower system {
                networking.tcFlower = {
                  enable = true;
                  metrics = {
                    enable = true;
                    mode = "textfile";
                    interval = "50ms";
                  };
                  blocks.a = {
                    id = 22;
                    interfaces = [ "swp1" ];
                  };
                };
              };
            }
          ];

          sn2410AssertionCases = [
            {
              name = "fancontrol-conflict";
              expected = "cannot both be enabled";
              eval = evalSn2410 {
                hardware.fancontrol = {
                  enable = true;
                  config = "INTERVAL=10";
                };
              };
            }
            {
              name = "fancontrol-min-ge-max";
              expected = "minTemp must be strictly less than maxTemp";
              eval = evalSn2410 {
                hardware.mellanox.sn2410.fancontrol = {
                  minTemp = 80;
                  maxTemp = 80;
                };
              };
            }
            {
              name = "fancontrol-minpwm-gt-minstop";
              expected = "minPwm must be <= minStop";
              eval = evalSn2410 {
                hardware.mellanox.sn2410.fancontrol = {
                  minPwm = 80;
                  minStop = 50;
                };
              };
            }
            {
              name = "fancontrol-minstop-255";
              expected = "minStop and minPwm must be < 255";
              eval = evalSn2410 {
                hardware.mellanox.sn2410.fancontrol = {
                  minStop = 255;
                };
              };
            }
            {
              name = "fancontrol-unsafe-attr";
              expected = "plain sysfs attribute names";
              eval = evalSn2410 {
                hardware.mellanox.sn2410.fancontrol = {
                  pwm = "../pwm1";
                };
              };
            }
          ];
        in
        {
          tc-flower-ctl = self.packages.${system}.tc-flower-ctl;

          # Verify module eval, zero warnings, AND end-to-end Nix-JSON -> tc-flower-ctl contract.
          nixos-tc-flower-eval = pkgs.runCommand "check-nixos-tc-flower-eval" { } ''
            test ${lib.escapeShellArg (toString (builtins.length (failedAssertions tcFlowerTextfileEval)))} -eq 0
            test ${lib.escapeShellArg (toString (builtins.length tcFlowerTextfileEval.config.warnings))} -eq 0
            test ${lib.escapeShellArg (if tcFlowerTextfileEval.config.systemd.services.tc-flower.reloadIfChanged then "1" else "0")} -eq 1
            exec_start=${lib.escapeShellArg tcFlowerTextfileEval.config.systemd.services.tc-flower.serviceConfig.ExecStart}
            exec_reload=${lib.escapeShellArg tcFlowerTextfileEval.config.systemd.services.tc-flower.serviceConfig.ExecReload}
            metrics_start=${lib.escapeShellArg tcFlowerTextfileEval.config.systemd.services.tc-flower-metrics.serviceConfig.ExecStart}
            echo "$exec_reload" | grep -q "apply"
            echo "$metrics_start" | grep -q "export-textfile"
            echo "$metrics_start" | grep -q -- "--include-pref-label"

            # Extract the generated tc-flower-config.json path and run the real tc-flower-ctl
            # exporter against it with a stub tc binary to catch Nix<->Python schema drift.
            cfg_path=$(echo "$exec_start" | grep -oE '/nix/store/[^ "]+-tc-flower-config\.json' | head -n1)
            test -f "$cfg_path"

            cat > fake-tc <<'EOF'
            #!${pkgs.bash}/bin/bash
            case "$*" in
              *"show block 22")
                echo '[{"protocol":"ip","pref":100,"kind":"flower","chain":0,"options":{"handle":1,"in_hw":true,"actions":[{"order":1,"kind":"gact","stats":{"packets":7,"bytes":700,"drops":7,"overlimits":0}}]}},{"protocol":"ip","pref":100,"kind":"flower","chain":1,"options":{"handle":1,"in_hw":true,"actions":[{"order":1,"kind":"police","stats":{"packets":3,"bytes":300,"drops":1,"overlimits":1}},{"order":2,"kind":"gact","stats":{"packets":2,"bytes":200,"drops":2,"overlimits":0}}]}}]'
                ;;
              *"show block 23")
                echo '[{"protocol":"802.1Q","pref":100,"kind":"flower","chain":0,"options":{"handle":1,"in_hw":true,"actions":[{"order":1,"kind":"gact","stats":{"packets":1,"bytes":64,"drops":1,"overlimits":0}}]}}]'
                ;;
              *)
                echo "unexpected tc args: $*" >&2
                exit 1
                ;;
            esac
            EOF
            chmod +x fake-tc

            ${self.packages.${system}.tc-flower-ctl}/bin/tc-flower-ctl \
              --tc-bin "$PWD/fake-tc" \
              --state-dir "$PWD/state" \
              --config "$cfg_path" \
              export-once --out "$PWD/out.prom"

            grep -q 'tc_flower_scrape_success 1' "$PWD/out.prom"
            grep -q 'rule="drop-node-exporter"' "$PWD/out.prom"
            grep -q 'chain="1",protocol="ip",rule="police-then-drop"} 3' "$PWD/out.prom"
            grep -q 'rule="drop-v200"' "$PWD/out.prom"
            touch "$out"
          '';

          nixos-tc-flower-assertions =
            mkAssertionCheck pkgs "check-nixos-tc-flower-assertions" tcFlowerAssertionCases;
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

          nixos-sn2410-assertions =
            mkAssertionCheck pkgs "check-nixos-sn2410-assertions" sn2410AssertionCases;
        }
      );
    };
}
