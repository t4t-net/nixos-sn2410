{
  config,
  lib,
  pkgs,
  utils,
  ...
}:
let
  cfg = config.networking.tcFlower;

  matchSubmodule = lib.types.submodule {
    options = {
      vlanId = lib.mkOption {
        type = lib.types.nullOr (lib.types.ints.between 0 4095);
        default = null;
        description = "802.1Q VLAN ID (`vlan_id`, 0-4095). Requires `protocol = \"802.1q\"` or `\"802.1ad\"`.";
      };
      vlanEthtype = lib.mkOption {
        type = lib.types.nullOr lib.types.nonEmptyStr;
        default = null;
        description = "Inner EtherType for 802.1Q frames (`vlan_ethtype`, e.g. `ipv4`, `ipv6`). Requires `protocol = \"802.1q\"` or `\"802.1ad\"`.";
      };
      srcMac = lib.mkOption {
        type = lib.types.nullOr lib.types.nonEmptyStr;
        default = null;
        description = "Source MAC address (`src_mac`).";
      };
      dstMac = lib.mkOption {
        type = lib.types.nullOr lib.types.nonEmptyStr;
        default = null;
        description = "Destination MAC address (`dst_mac`).";
      };
      ipProto = lib.mkOption {
        type = lib.types.nullOr lib.types.nonEmptyStr;
        default = null;
        description = "IP protocol (`ip_proto`, e.g. `tcp`, `udp`, `icmp`, `icmpv6`).";
      };
      srcIp = lib.mkOption {
        type = lib.types.nullOr lib.types.nonEmptyStr;
        default = null;
        description = "Source IP address or CIDR prefix (`src_ip`).";
      };
      dstIp = lib.mkOption {
        type = lib.types.nullOr lib.types.nonEmptyStr;
        default = null;
        description = "Destination IP address or CIDR prefix (`dst_ip`).";
      };
      srcPort = lib.mkOption {
        type = lib.types.nullOr (lib.types.either lib.types.port lib.types.nonEmptyStr);
        default = null;
        description = "Source L4 port or range (`src_port`, e.g. `443` or `1024-65535`). Requires `ipProto`.";
      };
      dstPort = lib.mkOption {
        type = lib.types.nullOr (lib.types.either lib.types.port lib.types.nonEmptyStr);
        default = null;
        description = "Destination L4 port or range (`dst_port`, e.g. `9100` or `8000-8080`). Requires `ipProto`.";
      };
      tcpFlags = lib.mkOption {
        type = lib.types.nullOr lib.types.nonEmptyStr;
        default = null;
        description = "TCP flags mask (`tcp_flags`, e.g. `syn/syn` or `0x02/0x12`). Requires `ipProto = \"tcp\"`.";
      };
      extra = lib.mkOption {
        type = lib.types.listOf lib.types.nonEmptyStr;
        default = [ ];
        description = "Additional raw `tc flower` match tokens (one argv token per list element, no embedded whitespace).";
      };
    };
  };

  actionSubmodule = lib.types.submodule {
    options = {
      police = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.submodule {
            options = {
              rate = lib.mkOption {
                type = lib.types.nonEmptyStr;
                description = "Policer rate (e.g. `100mbit`, `1gbit`).";
              };
              burst = lib.mkOption {
                type = lib.types.nonEmptyStr;
                description = "Policer burst size (e.g. `1m`, `256k`).";
              };
              conformExceed = lib.mkOption {
                type = lib.types.nonEmptyStr;
                default = "drop/ok";
                description = "Action on exceed/conform (`conform-exceed`, e.g. `drop/ok` or `drop/pipe`).";
              };
            };
          }
        );
        default = null;
        description = "Hardware rate-limiting policer action.";
      };
      mirred = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.submodule {
            options = {
              direction = lib.mkOption {
                type = lib.types.enum [
                  "egress"
                  "ingress"
                ];
                default = "egress";
                description = "Mirred direction.";
              };
              mode = lib.mkOption {
                type = lib.types.enum [
                  "mirror"
                  "redirect"
                ];
                default = "mirror";
                description = "Mirred mode (`mirror` for SPAN, `redirect` to steer).";
              };
              dev = lib.mkOption {
                type = lib.types.nonEmptyStr;
                description = "Target interface name (e.g. `swp48`).";
              };
            };
          }
        );
        default = null;
        description = "Hardware packet mirror (SPAN) or redirect action.";
      };
      gotoChain = lib.mkOption {
        type = lib.types.nullOr (lib.types.ints.between 0 4294967295);
        default = null;
        description = "Jump to another TC chain (`goto chain <N>`).";
      };
      verdict = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.enum [
            "drop"
            "pass"
            "ok"
            "trap"
          ]
        );
        default = null;
        description = "Optional terminal verdict action appended after other actions.";
      };
      extra = lib.mkOption {
        type = lib.types.listOf lib.types.nonEmptyStr;
        default = [ ];
        description = "Additional raw `tc` action tokens (without leading `action`; one argv token per list element).";
      };
    };
  };

  ruleSubmodule = lib.types.submodule {
    options = {
      name = lib.mkOption {
        type = lib.types.nullOr lib.types.nonEmptyStr;
        default = null;
        description = "Optional human-readable rule label for Prometheus metrics (must be unique per block and chain).";
      };
      protocol = lib.mkOption {
        type = lib.types.nonEmptyStr;
        default = "ip";
        description = "EtherType / protocol (`ip`, `ipv6`, `802.1q`, `802.1ad`, `arp`, `all`).";
      };
      pref = lib.mkOption {
        type = lib.types.nullOr (lib.types.ints.between 1 65535);
        default = null;
        description = "Rule priority (`pref`, 1-65535). Defaults to `100 + index * 10` in list order.";
      };
      chain = lib.mkOption {
        type = lib.types.nullOr (lib.types.ints.between 0 4294967295);
        default = null;
        description = "Optional TC chain number (defaults to chain 0).";
      };
      skipSw = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Pass `skip_sw` so the kernel rejects rules that cannot be offloaded to hardware.";
      };
      skipHw = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Pass `skip_hw` to force software-only evaluation.";
      };
      match = lib.mkOption {
        type = matchSubmodule;
        default = { };
        description = "Packet match criteria.";
      };
      action = lib.mkOption {
        type = lib.types.either (lib.types.enum [
          "drop"
          "pass"
          "ok"
          "trap"
        ]) actionSubmodule;
        description = "Rule action: shorthand string (`drop`, `pass`, `ok`, `trap`) or structured action attrset.";
      };
    };
  };

  blockSubmodule = lib.types.submodule {
    options = {
      id = lib.mkOption {
        type = lib.types.ints.between 1 4294967295;
        description = "Numeric TC block ID shared across `interfaces` (maps to a single TCAM region on mlxsw).";
      };
      direction = lib.mkOption {
        type = lib.types.enum [
          "ingress"
          "egress"
        ];
        default = "ingress";
        description = "Whether this block attaches as `ingress_block` or `egress_block` on `clsact`.";
      };
      interfaces = lib.mkOption {
        type = lib.types.listOf lib.types.nonEmptyStr;
        description = "Interfaces to bind to this shared TC block (e.g. `[ \"swp1\" \"swp2\" ]`).";
      };
      rules = lib.mkOption {
        type = lib.types.listOf ruleSubmodule;
        default = [ ];
        description = "Ordered list of `tc flower` rules installed on this block.";
      };
    };
  };

  renderMatch =
    m:
    lib.concatLists [
      (lib.optionals (m.vlanId != null) [
        "vlan_id"
        (toString m.vlanId)
      ])
      (lib.optionals (m.vlanEthtype != null) [
        "vlan_ethtype"
        m.vlanEthtype
      ])
      (lib.optionals (m.srcMac != null) [
        "src_mac"
        m.srcMac
      ])
      (lib.optionals (m.dstMac != null) [
        "dst_mac"
        m.dstMac
      ])
      (lib.optionals (m.ipProto != null) [
        "ip_proto"
        m.ipProto
      ])
      (lib.optionals (m.srcIp != null) [
        "src_ip"
        m.srcIp
      ])
      (lib.optionals (m.dstIp != null) [
        "dst_ip"
        m.dstIp
      ])
      (lib.optionals (m.srcPort != null) [
        "src_port"
        (toString m.srcPort)
      ])
      (lib.optionals (m.dstPort != null) [
        "dst_port"
        (toString m.dstPort)
      ])
      (lib.optionals (m.tcpFlags != null) [
        "tcp_flags"
        m.tcpFlags
      ])
      m.extra
    ];

  renderAction =
    a:
    if builtins.isString a then
      [
        "action"
        a
      ]
    else
      lib.concatLists [
        (lib.optionals (a.police != null) [
          "action"
          "police"
          "rate"
          a.police.rate
          "burst"
          a.police.burst
          "conform-exceed"
          a.police.conformExceed
        ])
        (lib.optionals (a.mirred != null) [
          "action"
          "mirred"
          a.mirred.direction
          a.mirred.mode
          "dev"
          a.mirred.dev
        ])
        (lib.optionals (a.gotoChain != null) [
          "action"
          "goto"
          "chain"
          (toString a.gotoChain)
        ])
        (lib.optionals (a.verdict != null) [
          "action"
          a.verdict
        ])
        (lib.optionals (a.extra != [ ]) ([ "action" ] ++ a.extra))
      ];

  compileRule =
    blockId: idx: rule:
    let
      pref = if rule.pref != null then rule.pref else 100 + idx * 10;
      chain = if rule.chain != null then rule.chain else 0;
      name = if rule.name != null then rule.name else "pref-${toString pref}";
      tokens = lib.concatLists [
        [
          "filter"
          "add"
          "block"
          (toString blockId)
          "protocol"
          rule.protocol
          "pref"
          (toString pref)
          "chain"
          (toString chain)
          "handle"
          "0x1"
          "flower"
        ]
        (lib.optional rule.skipSw "skip_sw")
        (lib.optional rule.skipHw "skip_hw")
        (renderMatch rule.match)
        (renderAction rule.action)
      ];
    in
    {
      inherit
        chain
        pref
        name
        tokens
        ;
      handle = 1;
      protocol = rule.protocol;
    };

  blockList = lib.attrValues cfg.blocks;
  blockIds = map (b: b.id) blockList;

  # Group per-interface ingress/egress block IDs so an interface can bind both on one clsact qdisc.
  allInterfaces = lib.unique (lib.concatMap (b: b.interfaces) blockList);
  ifaceBlocks = lib.genAttrs allInterfaces (
    iface:
    let
      inBlocks = builtins.filter (
        b: b.direction == "ingress" && builtins.elem iface b.interfaces
      ) blockList;
      outBlocks = builtins.filter (
        b: b.direction == "egress" && builtins.elem iface b.interfaces
      ) blockList;
    in
    {
      ingress = if inBlocks != [ ] then (builtins.head inBlocks).id else null;
      egress = if outBlocks != [ ] then (builtins.head outBlocks).id else null;
      ingressCount = builtins.length inBlocks;
      egressCount = builtins.length outBlocks;
    }
  );

  compiledBlocks = lib.mapAttrs' (
    blockName: block:
    lib.nameValuePair (toString block.id) {
      id = block.id;
      name = blockName;
      direction = block.direction;
      interfaces = block.interfaces;
      rules = lib.imap0 (idx: rule: compileRule block.id idx rule) block.rules;
    }
  ) cfg.blocks;

  desiredConfig = {
    interfaces = lib.mapAttrs (_: b: { inherit (b) ingress egress; }) ifaceBlocks;
    blocks = compiledBlocks;
  };

  desiredConfigFile = pkgs.writeText "tc-flower-config.json" (builtins.toJSON desiredConfig);

  compiledBlockList = lib.attrValues compiledBlocks;

  allPrefsInRange = lib.all (
    b: lib.all (r: r.pref >= 1 && r.pref <= 65535) b.rules
  ) compiledBlockList;

  allSlotsUnique = lib.all (
    b:
    let
      slots = map (r: "${toString r.chain}:${toString r.pref}") b.rules;
    in
    builtins.length (lib.unique slots) == builtins.length slots
  ) compiledBlockList;

  allNamesUnique = lib.all (
    b:
    let
      names = map (r: "${toString r.chain}:${r.name}") b.rules;
    in
    builtins.length (lib.unique names) == builtins.length names
  ) compiledBlockList;

  noTokenWhitespace = lib.all (
    b:
    lib.all (
      r: lib.all (tok: tok != "" && builtins.match ".*[[:space:]].*" tok == null) r.tokens
    ) b.rules
  ) compiledBlockList;

  allVlanMatchesValid = lib.all (
    b:
    lib.all (
      r:
      (r.match.vlanId == null && r.match.vlanEthtype == null)
      || builtins.elem (lib.toLower r.protocol) [
        "802.1q"
        "802.1ad"
      ]
    ) b.rules
  ) blockList;

  allPortMatchesValid = lib.all (
    b:
    lib.all (
      r: (r.match.srcPort == null && r.match.dstPort == null) || r.match.ipProto != null
    ) b.rules
  ) blockList;

  allTcpFlagsValid = lib.all (
    b:
    lib.all (
      r: r.match.tcpFlags == null || (r.match.ipProto != null && lib.toLower r.match.ipProto == "tcp")
    ) b.rules
  ) blockList;

  validInterval =
    let
      m = builtins.match "([0-9]+(\\.[0-9]+)?)(ms|s|m|h)?" cfg.metrics.interval;
      scale = {
        ms = 0.001;
        s = 1.0;
        m = 60.0;
        h = 3600.0;
      };
      numStr = builtins.elemAt m 0;
      unit = if builtins.elemAt m 2 == null then "s" else builtins.elemAt m 2;
      secs = (builtins.fromJSON numStr) * scale.${unit};
    in
    m != null && secs >= 0.1;

  ctlBin = "${cfg.package}/bin/tc-flower-ctl";
  promFile = "${cfg.metrics.textfileDir}/tc-flower.prom";
  includePrefArgs = lib.optional cfg.metrics.includePrefLabel "--include-pref-label";
in
{
  options.networking.tcFlower = {
    enable = lib.mkEnableOption "hardware-offloaded tc flower rules";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ../pkgs/tc-flower-ctl { };
      defaultText = lib.literalExpression "pkgs.callPackage ../pkgs/tc-flower-ctl { }";
      description = "The `tc-flower-ctl` package used to reconcile rules and export metrics.";
    };

    waitTimeout = lib.mkOption {
      type = lib.types.ints.positive;
      default = 15;
      description = "Seconds to wait for configured network interfaces to appear before failing apply.";
    };

    blocks = lib.mkOption {
      type = lib.types.attrsOf blockSubmodule;
      default = { };
      description = "Shared TC flower blocks and their ordered rules.";
    };

    metrics = {
      enable = lib.mkEnableOption "Prometheus exporter for tc flower block counters";

      mode = lib.mkOption {
        type = lib.types.enum [
          "textfile"
          "http"
        ];
        default = "textfile";
        description = ''
          How metrics are exposed:
          - `textfile`: persistent daemon writing `tc-flower.prom` atomically into `textfileDir` for `node_exporter`.
          - `http`: persistent unprivileged HTTP server exposing `/metrics` directly on `listenAddress:port`.
        '';
      };

      textfileDir = lib.mkOption {
        type = lib.types.nonEmptyStr;
        default = "/var/lib/prometheus-node-exporter-text-files";
        description = "Directory scraped by node_exporter's textfile collector (used in `textfile` mode; must be writable by root without CAP_DAC_OVERRIDE).";
      };

      interval = lib.mkOption {
        type = lib.types.nonEmptyStr;
        default = "15s";
        description = "Refresh interval for updating `tc-flower.prom` in `textfile` mode (minimum `100ms`, e.g. `15s`, `1m`).";
      };

      listenAddress = lib.mkOption {
        type = lib.types.nonEmptyStr;
        default = "127.0.0.1";
        description = "Bind address for the HTTP `/metrics` server (used in `http` mode).";
      };

      port = lib.mkOption {
        type = lib.types.port;
        default = 9942;
        description = "TCP port for the HTTP `/metrics` server (used in `http` mode).";
      };

      openFirewall = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Open `metrics.port` in the NixOS firewall (only applies in `http` mode).";
      };

      includePrefLabel = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Include the `pref` label on counter and `in_hw` metrics. Disabled by default so inserting
          a rule does not shift auto-assigned priorities and fracture Prometheus time series
          (`tc_flower_rule_info` always carries `pref`).
        '';
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = builtins.length (lib.unique blockIds) == builtins.length blockIds;
        message = "networking.tcFlower.blocks: duplicate TC block IDs";
      }
      {
        assertion = lib.all (b: b.interfaces != [ ]) blockList;
        message = "networking.tcFlower.blocks: every block must bind at least one interface";
      }
      {
        assertion = lib.all (b: b.ingressCount <= 1 && b.egressCount <= 1) (lib.attrValues ifaceBlocks);
        message = "networking.tcFlower.blocks: an interface can belong to at most one ingress block and one egress block";
      }
      {
        assertion = lib.all (b: lib.all (r: !(r.skipSw && r.skipHw)) b.rules) blockList;
        message = "networking.tcFlower: a rule cannot set both skipSw and skipHw";
      }
      {
        assertion = lib.all (b: lib.all (r: renderAction r.action != [ ]) b.rules) blockList;
        message = "networking.tcFlower: every rule must specify at least one action";
      }
      {
        assertion = allPrefsInRange;
        message = "networking.tcFlower: effective rule pref must be in 1..65535";
      }
      {
        assertion = allSlotsUnique;
        message = "networking.tcFlower: duplicate (chain, pref) within a block";
      }
      {
        assertion = allNamesUnique;
        message = "networking.tcFlower: duplicate rule name within a block and chain";
      }
      {
        assertion = noTokenWhitespace;
        message = "networking.tcFlower: rule match/action tokens must be non-empty and contain no whitespace (pass one argv token per list element)";
      }
      {
        assertion = allVlanMatchesValid;
        message = "networking.tcFlower: match.vlanId and match.vlanEthtype require protocol \"802.1q\" or \"802.1ad\"";
      }
      {
        assertion = allPortMatchesValid;
        message = "networking.tcFlower: match.srcPort and match.dstPort require match.ipProto";
      }
      {
        assertion = allTcpFlagsValid;
        message = "networking.tcFlower: match.tcpFlags requires match.ipProto = \"tcp\"";
      }
      {
        assertion = !(cfg.metrics.enable && cfg.metrics.mode == "textfile") || validInterval;
        message = "networking.tcFlower.metrics.interval: must be a duration of at least 100ms (e.g. '15s' or '1m')";
      }
    ];

    systemd.services.tc-flower = {
      description = "Apply declarative tc flower hardware-offloaded rules";
      after = [
        "systemd-udev-settle.service"
        "systemd-networkd.service"
        "network.target"
      ];
      wantedBy = [ "multi-user.target" ];
      reloadIfChanged = true;
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        RuntimeDirectory = "tc-flower";
        RuntimeDirectoryMode = "0755";
        RuntimeDirectoryPreserve = "yes";
        ExecStart = utils.escapeSystemdExecArgs [
          ctlBin
          "--config"
          desiredConfigFile
          "apply"
          "--wait-timeout"
          (toString cfg.waitTimeout)
        ];
        ExecReload = utils.escapeSystemdExecArgs [
          ctlBin
          "--config"
          desiredConfigFile
          "apply"
          "--wait-timeout"
          (toString cfg.waitTimeout)
        ];
        ExecStop = utils.escapeSystemdExecArgs [
          ctlBin
          "--config"
          desiredConfigFile
          "stop"
        ];
      };
    };

    systemd.tmpfiles.rules = lib.mkIf (cfg.metrics.enable && cfg.metrics.mode == "textfile") [
      "d ${cfg.metrics.textfileDir} 0755 root root -"
    ];

    systemd.services.tc-flower-metrics = lib.mkIf cfg.metrics.enable {
      description = "Export tc flower hardware rule counters for Prometheus";
      after = [ "tc-flower.service" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "simple";
        Restart = "on-failure";
        RestartSec = "5s";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        CapabilityBoundingSet = "";
        MemoryMax = "128M";
      }
      // (
        if cfg.metrics.mode == "http" then
          {
            DynamicUser = true;
            RestrictAddressFamilies = [
              "AF_INET"
              "AF_INET6"
              "AF_NETLINK"
              "AF_UNIX"
            ];
            ExecStart = utils.escapeSystemdExecArgs (
              [
                ctlBin
                "--config"
                desiredConfigFile
                "export-http"
                "--listen-address"
                cfg.metrics.listenAddress
                "--port"
                (toString cfg.metrics.port)
              ]
              ++ includePrefArgs
            );
          }
        else
          {
            ReadWritePaths = [ cfg.metrics.textfileDir ];
            RestrictAddressFamilies = [
              "AF_NETLINK"
              "AF_UNIX"
            ];
            ExecStart = utils.escapeSystemdExecArgs (
              [
                ctlBin
                "--config"
                desiredConfigFile
                "export-textfile"
                "--out"
                promFile
                "--interval"
                cfg.metrics.interval
              ]
              ++ includePrefArgs
            );
            ExecStopPost =
              "-"
              + utils.escapeSystemdExecArgs [
                "${pkgs.coreutils}/bin/rm"
                "-f"
                promFile
              ];
          }
      );
    };

    networking.firewall.allowedTCPPorts = lib.mkIf (
      cfg.metrics.enable && cfg.metrics.mode == "http" && cfg.metrics.openFirewall
    ) [ cfg.metrics.port ];
  };
}
