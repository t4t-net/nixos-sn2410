# nixos-sn2410

NixOS hardware support module for Mellanox / NVIDIA SN2410 Spectrum switches.

## What it does

- **Out-of-tree Mellanox platform modules (`mlx-modules`)**: Stock NixOS kernels already include `mlxsw_spectrum`, `mlxfw`, `i2c-mlxcpld`, and `regmap`, but leave `CONFIG_MELLANOX_PLATFORM` disabled. Since `CONFIG_MELLANOX_PLATFORM` is only a Kconfig menu bool that adds no kernel code itself, `mlx-modules` extracts the 5 standalone SN2410 `.c` drivers gated behind it (`mlx-platform`, `mlxreg-hotplug`, `mlxreg-io`, `mlxreg-fan`, `mlx_wdt`) directly from `kernel.src` and builds them via `boot.extraModulePackages` (additional drivers can be added via `extraDrivers`). This keeps your switch on the cached stock NixOS kernel (and cached ZFS) instead of compiling a full custom kernel on every bump.
- **Hardware quirks & dynamic fancontrol**: Blacklists `i2c_mux_reg`, loads `mlxfw`, enables firmware and Intel microcode, and runs `sn2410-fancontrol` against the dynamically discovered `mlxsw` hwmon device (configurable via `hardware.mellanox.sn2410.fancontrol`) so kernel bumps that shift `hwmonN` numbering do not break fan control.
- **Port naming**: Sets `net.ifnames=0` and `biosdevname=0` and adds a udev rule naming `mlxsw_spectrum*` front-panel ports `sw$attr{phys_port_name}` (`swp1`, `swp2`, ...).
- **Serial console**: Configures `console=ttyS0,115200` on the kernel cmdline and enables GRUB serial I/O on `ttyS0` when `boot.loader.grub.enable` is true.
- **CPU trap policer**: Auto-detects the `mlxsw_spectrum` devlink device (overridable via `hardware.mellanox.sn2410.cpuTrapPolicer.device`) and raises `devlink` trap policer 14 (default `131072` pps rate / `32768` burst) so switch-port traffic destined to the host CPU can saturate 1 GbE without exposing the CPU to multi-Mpps floods.
- **Recommended `mlxsw` sysctls**: Applies the standard Spectrum L3 switch/routing sysctls (forwarding, multipath hash/neigh, linkdown route handling, `ip_forward_update_priority = 0`, `rp_filter = 0`, neighbor GC thresholds) via `lib.mkDefault`, toggleable with `hardware.mellanox.sn2410.recommendedSysctls.enable`.
- **Declarative `tc flower` hardware offload (`networking.tcFlower`)**: Optional module (also exported standalone as `nixosModules.tc-flower`) for shared `clsact` ingress/egress blocks and typed `tc flower` rules reconciled hitlessly per block via `tc-flower-ctl`, with `skip_sw` enabled by default so rules that cannot offload to TCAM fail loudly, and a persistent Prometheus exporter supporting both `http` (`/metrics`) and `textfile` modes.

## Usage

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nixos-sn2410.url = "github:t4t-net/nixos-sn2410";
  };

  outputs = { nixpkgs, nixos-sn2410, ... }: {
    nixosConfigurations.my-switch = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        nixos-sn2410.nixosModules.default
        ./configuration.nix
      ];
    };
  };
}
```

When imported as a NixOS module, `mlx-modules` is built against your host's `config.boot.kernelPackages` automatically (no overlay required).

## Hardware-offloaded `tc flower` rules

```nix
networking.tcFlower = {
  enable = true;
  metrics = {
    enable = true;
    # "textfile" (default, persistent daemon writing tc-flower.prom for node_exporter)
    # or "http" (unprivileged /metrics endpoint on 127.0.0.1:9942)
    mode = "http";
  };
  blocks.uplink = {
    id = 22;
    direction = "ingress";
    interfaces = [ "swp1" "swp2" ];
    rules = [
      # drop inbound node_exporter probes at wire speed
      {
        name = "drop-node-exporter";
        protocol = "ip";
        match = { ipProto = "tcp"; dstPort = 9100; };
        action = "drop";
      }
      # police inbound ICMPv4
      {
        name = "police-icmpv4";
        protocol = "ip";
        match.ipProto = "icmp";
        action.police = { rate = "10mbit"; burst = "256k"; };
      }
    ];
  };
};
```

On `nixos-rebuild switch`, `tc-flower.service` reloads in place (`reloadIfChanged = true`) and diffs per block without flushing untouched rules, preserving hardware counters and avoiding fail-open windows.

Prometheus metrics include `tc_flower_scrape_success`, `tc_flower_block_scrape_success`, `tc_flower_scrape_timestamp_seconds`, `tc_flower_rule_info` (carrying `pref`), and per-rule `packets_total`, `bytes_total`, `drops_total`, `overlimits_total`, and `in_hw` keyed by `(block, block_id, chain, protocol, rule)`. Set `networking.tcFlower.metrics.includePrefLabel = true` if existing dashboards expect `pref` on counter series.

## Checks

Run `nix flake check -L` to execute:

- `tc-flower-ctl` Python unit tests
- `mlx-modules` builds against both `linuxPackages` and `linuxPackages_latest`
- NixOS module evaluation checks for `sn2410` (including shellcheck on helper scripts) and `tc-flower`
- Eval-time assertion checks for invalid `tcFlower` configs

## SN2410 Serial Shortcuts

- `Esc` + `R`, `Esc` + `r`, `Esc` + `R`: Reset button
- `Ctrl+a`, `Ctrl+b`: SysRq
- `Ctrl+b`: Enter BIOS
