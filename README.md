# nixos-sn2410

NixOS hardware support module for Mellanox / NVIDIA SN2410 Spectrum switches.

## What it does

- **Out-of-tree Mellanox platform modules (`mlx-modules`)**: Stock NixOS kernels already include `mlxsw_spectrum`, `mlxfw`, `i2c-mlxcpld`, and `regmap`, but leave `CONFIG_MELLANOX_PLATFORM` disabled. Since `CONFIG_MELLANOX_PLATFORM` is only a Kconfig menu bool that adds no kernel code itself, `mlx-modules` extracts the 8 standalone `.c` drivers gated behind it (`mlx-platform`, `mlxreg-dpu`, `mlxreg-hotplug`, `mlxreg-io`, `mlxreg-lc`, `nvsw-sn2201`, `mlxreg-fan`, `mlx_wdt`) directly from `kernel.src` and builds them via `boot.extraModulePackages`. This keeps your switch on the cached stock NixOS kernel (and cached ZFS) instead of compiling a full custom kernel on every bump.
- **Hardware quirks**: Blacklists `i2c_mux_reg`, loads `mlxfw` and `kvm-intel`, enables firmware, and sets up `fancontrol` against `mlxsw` (`pwm1`).
- **Port naming**: Adds a udev rule naming `mlxsw_spectrum*` front-panel ports `sw$attr{phys_port_name}` (`swp1`, `swp2`, ...).
- **Serial console**: Configures `console=ttyS0,115200` on the kernel cmdline and enables GRUB serial I/O on `ttyS0` when `boot.loader.grub.enable` is true.
- **CPU trap policer**: Raises `devlink` trap policer 14 on `pci/0000:03:00.0` (default `131072` pps rate / `32768` burst, configurable via `hardware.mellanox.sn2410.cpuTrapPolicer`) so switch-port traffic destined to the host CPU can saturate 1 GbE without exposing the CPU to multi-Mpps floods.
- **Recommended `mlxsw` sysctls**: Applies the standard Spectrum L3 switch/routing sysctls (forwarding, multipath hash/neigh, linkdown route handling, `ip_forward_update_priority = 0`, `rp_filter = 0`, neighbor GC thresholds) via `lib.mkDefault`, toggleable with `hardware.mellanox.sn2410.recommendedSysctls.enable`.
- **Declarative `tc flower` hardware offload (`networking.tcFlower`)**: Optional module (also exported standalone as `nixosModules.tc-flower`) for shared `clsact` ingress/egress blocks and typed `tc flower` rules applied via `tc -batch`, with `skip_sw` enabled by default so rules that cannot offload to TCAM fail loudly.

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
  metrics.enable = true;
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

## SN2410 Serial Shortcuts

- `Esc` + `R`, `Esc` + `r`, `Esc` + `R`: Reset button
- `Ctrl+a`, `Ctrl+b`: SysRq
- `Ctrl+b`: Enter BIOS
