{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.networking.tcFlower;

  matchSubmodule = lib.types.submodule {
    options = {
      vlanId = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.unsigned;
        default = null;
        description = "802.1Q VLAN ID (`vlan_id`).";
      };
      vlanEthtype = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Inner EtherType for 802.1Q frames (`vlan_ethtype`, e.g. `ipv4`, `ipv6`).";
      };
      srcMac = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Source MAC address (`src_mac`).";
      };
      dstMac = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Destination MAC address (`dst_mac`).";
      };
      ipProto = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "IP protocol (`ip_proto`, e.g. `tcp`, `udp`, `icmp`, `icmpv6`).";
      };
      srcIp = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Source IP address or CIDR prefix (`src_ip`).";
      };
      dstIp = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Destination IP address or CIDR prefix (`dst_ip`).";
      };
      srcPort = lib.mkOption {
        type = lib.types.nullOr (lib.types.either lib.types.port lib.types.str);
        default = null;
        description = "Source L4 port or range (`src_port`, e.g. `443` or `1024-65535`).";
      };
      dstPort = lib.mkOption {
        type = lib.types.nullOr (lib.types.either lib.types.port lib.types.str);
        default = null;
        description = "Destination L4 port or range (`dst_port`, e.g. `9100` or `8000-8080`).";
      };
      tcpFlags = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "TCP flags mask (`tcp_flags`, e.g. `syn/syn` or `0x02/0x12`).";
      };
      extra = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Additional raw `tc flower` match tokens appended after structured matchers.";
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
                type = lib.types.str;
                description = "Policer rate (e.g. `100mbit`, `1gbit`).";
              };
              burst = lib.mkOption {
                type = lib.types.str;
                description = "Policer burst size (e.g. `1m`, `256k`).";
              };
              conformExceed = lib.mkOption {
                type = lib.types.str;
                default = "drop/ok";
                description = "Action on exceed/conform (`conform-exceed`, e.g. `drop/ok`).";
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
                type = lib.types.str;
                description = "Target interface name (e.g. `swp48`).";
              };
            };
          }
        );
        default = null;
        description = "Hardware packet mirror (SPAN) or redirect action.";
      };
      gotoChain = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.unsigned;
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
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Additional raw `tc` action tokens (without leading `action`).";
      };
    };
  };

  ruleSubmodule = lib.types.submodule {
    options = {
      name = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional human-readable rule label for Prometheus metrics.";
      };
      protocol = lib.mkOption {
        type = lib.types.str;
        default = "ip";
        description = "EtherType / protocol (`ip`, `ipv6`, `802.1q`, `arp`, `all`).";
      };
      pref = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.positive;
        default = null;
        description = "Rule priority (`pref`). Defaults to `100 + index * 10` in list order.";
      };
      chain = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.unsigned;
        default = null;
        description = "Optional TC chain number.";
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
        type = lib.types.ints.positive;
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
        type = lib.types.listOf lib.types.str;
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

  renderRule =
    blockId: idx: rule:
    let
      pref = if rule.pref != null then rule.pref else 100 + idx * 10;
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
        ]
        (lib.optionals (rule.chain != null) [
          "chain"
          (toString rule.chain)
        ])
        [ "flower" ]
        (lib.optional rule.skipSw "skip_sw")
        (lib.optional rule.skipHw "skip_hw")
        (renderMatch rule.match)
        (renderAction rule.action)
      ];
    in
    lib.concatStringsSep " " tokens;

  blockList = lib.attrValues cfg.blocks;
  blockIds = map (b: b.id) blockList;

  # Group per-interface ingress/egress block IDs so an interface can bind both on one clsact qdisc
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

  batchContent = lib.concatStringsSep "\n" (
    lib.concatMap (b: lib.imap0 (idx: rule: renderRule b.id idx rule) b.rules) blockList
  );

  batchFile = pkgs.writeText "tc-flower.batch" (batchContent + "\n");

  qdiscSetupLines = lib.mapAttrsToList (
    iface: b:
    let
      args = lib.concatStringsSep " " (
        (lib.optional (b.ingress != null) "ingress_block ${toString b.ingress}")
        ++ (lib.optional (b.egress != null) "egress_block ${toString b.egress}")
      );
      checks = lib.concatStringsSep " && " (
        [ ''[[ "$cur" == *"clsact"* ]]'' ]
        ++ (lib.optional (b.ingress != null) ''[[ "$cur" == *"ingress_block ${toString b.ingress}"* ]]'')
        ++ (lib.optional (b.egress != null) ''[[ "$cur" == *"egress_block ${toString b.egress}"* ]]'')
      );
    in
    ''
      cur=$(tc qdisc show dev ${lib.escapeShellArg iface} clsact 2>/dev/null || true)
      if ! { ${checks}; }; then
        tc qdisc del dev ${lib.escapeShellArg iface} clsact 2>/dev/null || true
        tc qdisc add dev ${lib.escapeShellArg iface} ${args} clsact
      fi
    ''
  ) ifaceBlocks;

  flushBlockLines = map (id: "tc filter del block ${toString id} 2>/dev/null || true") blockIds;

  applyScript = pkgs.writeShellApplication {
    name = "tc-flower-apply";
    runtimeInputs = [ pkgs.iproute2 ];
    text = ''
      ${lib.concatStringsSep "\n" qdiscSetupLines}
      ${lib.concatStringsSep "\n" flushBlockLines}
      ${lib.optionalString (batchContent != "") "tc -batch ${batchFile}"}
    '';
  };

  stopScript = pkgs.writeShellApplication {
    name = "tc-flower-stop";
    runtimeInputs = [ pkgs.iproute2 ];
    text = lib.concatStringsSep "\n" (
      if flushBlockLines != [ ] then flushBlockLines else [ ":" ]
    );
  };

  ruleMeta = lib.mapAttrs' (
    blockName: block:
    lib.nameValuePair (toString block.id) {
      name = blockName;
      rules = builtins.listToAttrs (
        lib.imap0 (
          idx: rule:
          let
            pref = if rule.pref != null then rule.pref else 100 + idx * 10;
          in
          {
            name = toString pref;
            value = {
              name = if rule.name != null then rule.name else "pref-${toString pref}";
            };
          }
        ) block.rules
      );
    }
  ) cfg.blocks;

  ruleMetaFile = pkgs.writeText "tc-flower-meta.json" (builtins.toJSON ruleMeta);

  metricsScript = pkgs.writers.writePython3 "tc-flower-metrics" { flakeIgnore = [ "E501" ]; } ''
    import json
    import os
    import pathlib
    import subprocess

    META_PATH = pathlib.Path(${builtins.toJSON "${ruleMetaFile}"})
    OUT_DIR = pathlib.Path(${builtins.toJSON cfg.metrics.textfileDir})
    OUT_PATH = OUT_DIR / "tc-flower.prom"
    TC_BIN = ${builtins.toJSON "${pkgs.iproute2}/bin/tc"}


    def esc(val):
        return str(val).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


    def fmt_labels(labels):
        return ",".join(f'{k}="{esc(v)}"' for k, v in labels.items())


    def main():
        meta = json.loads(META_PATH.read_text())
        packets_lines = []
        bytes_lines = []
        drops_lines = []
        overlimits_lines = []
        in_hw_lines = []

        for block_id, bmeta in sorted(meta.items(), key=lambda kv: int(kv[0])):
            proc = subprocess.run(
                [TC_BIN, "-j", "-s", "filter", "show", "block", block_id],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                continue
            entries = json.loads(proc.stdout)
            for entry in entries:
                opts = entry.get("options") or {}
                if "handle" not in opts:
                    continue
                pref = str(entry.get("pref", ""))
                proto = str(entry.get("protocol", ""))
                rmeta = bmeta["rules"].get(pref, {})
                rule_name = rmeta.get("name", f"pref-{pref}")
                in_hw = 1 if opts.get("in_hw") else 0

                actions = opts.get("actions") or []
                stats = actions[0].get("stats", {}) if actions else {}
                pkts = int(stats.get("packets", 0))
                byt = int(stats.get("bytes", 0))
                drops = int(stats.get("drops", 0))
                overlimits = int(stats.get("overlimits", 0))

                lbl = fmt_labels(
                    {
                        "block": bmeta["name"],
                        "block_id": block_id,
                        "pref": pref,
                        "protocol": proto,
                        "rule": rule_name,
                    }
                )
                packets_lines.append(f"tc_flower_rule_packets_total{{{lbl}}} {pkts}")
                bytes_lines.append(f"tc_flower_rule_bytes_total{{{lbl}}} {byt}")
                drops_lines.append(f"tc_flower_rule_drops_total{{{lbl}}} {drops}")
                overlimits_lines.append(
                    f"tc_flower_rule_overlimits_total{{{lbl}}} {overlimits}"
                )
                in_hw_lines.append(f"tc_flower_rule_in_hw{{{lbl}}} {in_hw}")

        out = [
            "# HELP tc_flower_rule_packets_total Packets matched by tc flower rule.",
            "# TYPE tc_flower_rule_packets_total counter",
            *packets_lines,
            "# HELP tc_flower_rule_bytes_total Bytes matched by tc flower rule.",
            "# TYPE tc_flower_rule_bytes_total counter",
            *bytes_lines,
            "# HELP tc_flower_rule_drops_total Packets dropped by tc flower rule.",
            "# TYPE tc_flower_rule_drops_total counter",
            *drops_lines,
            "# HELP tc_flower_rule_overlimits_total Packets exceeding tc flower policer limit.",
            "# TYPE tc_flower_rule_overlimits_total counter",
            *overlimits_lines,
            "# HELP tc_flower_rule_in_hw Whether the tc flower rule is offloaded to hardware (1 or 0).",
            "# TYPE tc_flower_rule_in_hw gauge",
            *in_hw_lines,
            "",
        ]
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        tmp = OUT_PATH.with_suffix(".prom.tmp")
        tmp.write_text("\n".join(out))
        os.replace(tmp, OUT_PATH)


    if __name__ == "__main__":
        main()
  '';
in
{
  options.networking.tcFlower = {
    enable = lib.mkEnableOption "hardware-offloaded tc flower rules";

    blocks = lib.mkOption {
      type = lib.types.attrsOf blockSubmodule;
      default = { };
      description = "Shared TC flower blocks and their ordered rules.";
    };

    metrics = {
      enable = lib.mkEnableOption "Prometheus textfile exporter for tc flower block counters";

      textfileDir = lib.mkOption {
        type = lib.types.str;
        default = "/var/lib/prometheus-node-exporter-text-files";
        description = "Directory scraped by node_exporter's textfile collector.";
      };

      interval = lib.mkOption {
        type = lib.types.str;
        default = "15s";
        description = "Systemd timer interval for updating tc-flower.prom.";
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
        assertion = lib.all (b: b.ingressCount <= 1 && b.egressCount <= 1) (lib.attrValues ifaceBlocks);
        message = "networking.tcFlower.blocks: an interface can belong to at most one ingress block and one egress block";
      }
      {
        assertion = lib.all (b: lib.all (r: !(r.skipSw && r.skipHw)) b.rules) blockList;
        message = "networking.tcFlower: a rule cannot set both skipSw and skipHw";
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
      restartTriggers = [
        batchFile
        applyScript
      ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${applyScript}/bin/tc-flower-apply";
        ExecStop = "${stopScript}/bin/tc-flower-stop";
      };
    };

    systemd.services.tc-flower-metrics = lib.mkIf cfg.metrics.enable {
      description = "Export tc flower hardware rule counters for Prometheus node_exporter";
      after = [ "tc-flower.service" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${metricsScript}";
      };
    };

    systemd.timers.tc-flower-metrics = lib.mkIf cfg.metrics.enable {
      description = "Periodically export tc flower hardware rule counters";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "15s";
        OnUnitActiveSec = cfg.metrics.interval;
        AccuracySec = "1s";
        Unit = "tc-flower-metrics.service";
      };
    };
  };
}
