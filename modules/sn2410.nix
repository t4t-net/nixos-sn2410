{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.hardware.mellanox.sn2410;

  fancontrolScript = pkgs.writeShellApplication {
    name = "sn2410-fancontrol";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.gnused
      pkgs.lm_sensors
    ];
    text = ''
      deadline=$((SECONDS + ${toString cfg.fancontrol.waitTimeout}))
      hwmon=""
      while true; do
        for dir in /sys/class/hwmon/hwmon*; do
          [ -d "$dir" ] || continue
          if [ -r "$dir/name" ] \
            && [ "$(cat "$dir/name")" = ${lib.escapeShellArg cfg.fancontrol.hwmonName} ] \
            && [ -e "$dir/${cfg.fancontrol.pwm}" ] \
            && [ -r "$dir/${cfg.fancontrol.tempInput}" ]; then
            hwmon=$(basename "$dir")
            break
          fi
        done
        if [ -n "$hwmon" ]; then
          break
        fi
        if [ "$SECONDS" -ge "$deadline" ]; then
          echo "sn2410-fancontrol: timed out waiting for hwmon ${lib.escapeShellArg cfg.fancontrol.hwmonName} with ${cfg.fancontrol.pwm} and ${cfg.fancontrol.tempInput}" >&2
          exit 1
        fi
        sleep 0.5
      done

      devpath=$(readlink -f "/sys/class/hwmon/$hwmon/device" | sed 's|^/sys/||')
      devname=$(tr ' \t=' '___' < "/sys/class/hwmon/$hwmon/name")
      conf="/run/sn2410-fancontrol/fancontrol.conf"

      cat > "$conf" <<EOF
      INTERVAL=${toString cfg.fancontrol.interval}
      DEVPATH=$hwmon=$devpath
      DEVNAME=$hwmon=$devname
      FCTEMPS=$hwmon/${cfg.fancontrol.pwm}=$hwmon/${cfg.fancontrol.tempInput}
      FCFANS= $hwmon/${cfg.fancontrol.pwm}=
      MINTEMP=$hwmon/${cfg.fancontrol.pwm}=${toString cfg.fancontrol.minTemp}
      MAXTEMP=$hwmon/${cfg.fancontrol.pwm}=${toString cfg.fancontrol.maxTemp}
      MINSTART=$hwmon/${cfg.fancontrol.pwm}=${toString cfg.fancontrol.minStart}
      MINSTOP=$hwmon/${cfg.fancontrol.pwm}=${toString cfg.fancontrol.minStop}
      MINPWM=$hwmon/${cfg.fancontrol.pwm}=${toString cfg.fancontrol.minPwm}
      EOF

      exec fancontrol "$conf"
    '';
  };

  policerScript = pkgs.writeShellApplication {
    name = "sn2410-devlink-policer";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.iproute2
      pkgs.jq
    ];
    text = ''
      dev=${lib.escapeShellArg (if cfg.cpuTrapPolicer.device != null then cfg.cpuTrapPolicer.device else "")}
      deadline=$((SECONDS + ${toString cfg.cpuTrapPolicer.waitTimeout}))

      if [ -z "$dev" ]; then
        while true; do
          dev=$(devlink -j dev info 2>/dev/null \
            | jq -r '.info // {} | to_entries[] | select(.value.driver == "mlxsw_spectrum") | .key' \
            | head -n1 || true)
          if [ -n "$dev" ]; then
            break
          fi
          if [ "$SECONDS" -ge "$deadline" ]; then
            echo "sn2410-devlink-policer: timed out waiting for mlxsw_spectrum devlink device" >&2
            exit 1
          fi
          sleep 0.5
        done
      fi

      exec devlink trap policer set "$dev" \
        policer ${toString cfg.cpuTrapPolicer.policerId} \
        rate ${toString cfg.cpuTrapPolicer.rate} \
        burst ${toString cfg.cpuTrapPolicer.burst}
    '';
  };
in
{
  imports = [
    ./tc-flower.nix
  ];

  options.hardware.mellanox.sn2410 = {
    cpuTrapPolicer = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Raise the mlxsw devlink trap policer rate for switch-port traffic destined to the host CPU.";
      };
      device = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "pci/0000:03:00.0";
        description = "Explicit devlink device handle. When null, auto-detects the `mlxsw_spectrum` device via `devlink -j dev info`.";
      };
      policerId = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 14;
        description = "Devlink trap policer ID to configure.";
      };
      rate = lib.mkOption {
        type = lib.types.ints.positive;
        default = 131072;
        description = "Devlink trap policer rate (packets/sec).";
      };
      burst = lib.mkOption {
        type = lib.types.ints.positive;
        default = 32768;
        description = "Devlink trap policer burst size (packets, power of 2).";
      };
      waitTimeout = lib.mkOption {
        type = lib.types.ints.positive;
        default = 15;
        description = "Seconds to wait for the `mlxsw_spectrum` devlink device to appear at boot.";
      };
    };

    fancontrol = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Run `fancontrol` against the dynamically discovered `mlxsw` hwmon device.";
      };
      hwmonName = lib.mkOption {
        type = lib.types.str;
        default = "mlxsw";
        description = "Expected `/sys/class/hwmon/hwmon*/name` value for the switch ASIC hwmon.";
      };
      pwm = lib.mkOption {
        type = lib.types.str;
        default = "pwm1";
        description = "PWM control attribute name under the discovered hwmon directory.";
      };
      tempInput = lib.mkOption {
        type = lib.types.str;
        default = "temp1_input";
        description = "Temperature sensor attribute name under the discovered hwmon directory.";
      };
      interval = lib.mkOption {
        type = lib.types.ints.positive;
        default = 10;
        description = "Fancontrol polling interval in seconds.";
      };
      minTemp = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 40;
        description = "Temperature (C) at or below which PWM stays at `minPwm`.";
      };
      maxTemp = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 80;
        description = "Temperature (C) at or above which PWM ramps to 100%.";
      };
      minStart = lib.mkOption {
        type = lib.types.ints.between 0 255;
        default = 50;
        description = "Minimum PWM value to start fans spinning.";
      };
      minStop = lib.mkOption {
        type = lib.types.ints.between 0 255;
        default = 50;
        description = "Minimum PWM value below which fans stop.";
      };
      minPwm = lib.mkOption {
        type = lib.types.ints.between 0 255;
        default = 0;
        description = "PWM floor below `minTemp`.";
      };
      waitTimeout = lib.mkOption {
        type = lib.types.ints.positive;
        default = 15;
        description = "Seconds to wait for the `mlxsw` hwmon device to appear at boot.";
      };
    };

    recommendedSysctls.enable = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Apply the recommended mlxsw/Spectrum L3 switch and routing sysctls.";
    };
  };

  config = {
    assertions = [
      {
        assertion = !(cfg.fancontrol.enable && config.hardware.fancontrol.enable);
        message = "hardware.mellanox.sn2410.fancontrol and hardware.fancontrol cannot both be enabled; disable one to avoid fighting over mlxsw pwm1";
      }
      {
        assertion = !cfg.fancontrol.enable || cfg.fancontrol.minTemp < cfg.fancontrol.maxTemp;
        message = "hardware.mellanox.sn2410.fancontrol: minTemp must be strictly less than maxTemp";
      }
    ];

    boot.initrd.availableKernelModules = [
      "ahci"
      "ehci_pci"
      "xhci_pci"
      "usbhid"
      "usb_storage"
      "sd_mod"
    ];

    boot.kernelModules = [
      "mlxfw"
    ];

    # mlx-platform instantiates i2c-mux-reg for the CPLD I2C muxes, which unblocks
    # mlxreg-hotplug — but mlx-platform hardcodes legacy IRQ 17 which is unmapped on
    # the IOAPIC under UEFI (request_irq fails with -EINVAL). Blacklisting i2c_mux_reg
    # avoids 16 unused muxed I2C buses.
    boot.blacklistedKernelModules = [
      "i2c_mux_reg"
    ];

    boot.extraModulePackages = [
      (pkgs.callPackage ../pkgs/mlx-modules.nix {
        inherit (config.boot.kernelPackages) kernel kernelModuleMakeFlags;
      })
    ];

    # net.ifnames=0 and biosdevname=0 are intentional: front-panel switch ports are
    # named swp1..swp56 by the udev rule below, and mgmt ports stay eth0/eth1.
    boot.kernelParams = [
      "console=tty0"
      "console=ttyS0,115200"
      "net.ifnames=0"
      "biosdevname=0"
    ];

    boot.loader.grub.extraConfig = lib.mkIf config.boot.loader.grub.enable ''
      serial --speed=115200 --unit=0 --word=8 --parity=no --stop=1
      terminal_input console serial
      terminal_output console serial
    '';

    hardware.enableAllFirmware = lib.mkDefault true;
    hardware.cpu.intel.updateMicrocode = lib.mkDefault true;

    services.udev.extraRules = ''
      SUBSYSTEM=="net", ACTION=="add", DRIVERS=="mlxsw_spectrum*", NAME="sw$attr{phys_port_name}"
    '';

    systemd.services.sn2410-fancontrol = lib.mkIf cfg.fancontrol.enable {
      description = "Dynamic mlxsw fancontrol daemon for Mellanox SN2410";
      documentation = [ "man:fancontrol(8)" ];
      after = [ "systemd-udev-settle.service" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "simple";
        Restart = "on-failure";
        RestartSec = "5s";
        RuntimeDirectory = "sn2410-fancontrol";
        ExecStart = "${fancontrolScript}/bin/sn2410-fancontrol";
      };
    };

    systemd.services.sn2410-devlink-policer = lib.mkIf cfg.cpuTrapPolicer.enable {
      description = "Raise mlxsw devlink trap policer rate for host-bound traffic";
      after = [
        "systemd-udev-settle.service"
        "network.target"
      ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${policerScript}/bin/sn2410-devlink-policer";
      };
    };

    boot.kernel.sysctl = lib.mkIf cfg.recommendedSysctls.enable (
      lib.mapAttrs (_: lib.mkDefault) {
        "net.ipv4.ip_forward" = "1";
        "net.ipv6.conf.all.forwarding" = "1";
        "net.ipv6.conf.default.forwarding" = "1";
        "net.ipv6.conf.all.keep_addr_on_down" = "1";
        "net.ipv6.conf.default.keep_addr_on_down" = "1";
        "net.ipv4.conf.all.ignore_routes_with_linkdown" = "1";
        "net.ipv6.conf.all.ignore_routes_with_linkdown" = "1";
        "net.ipv4.conf.default.ignore_routes_with_linkdown" = "1";
        "net.ipv6.conf.default.ignore_routes_with_linkdown" = "1";
        "net.ipv4.fib_multipath_hash_policy" = "1";
        "net.ipv6.fib_multipath_hash_policy" = "1";
        "net.ipv6.conf.all.ndisc_notify" = "1";
        "net.ipv6.conf.default.ndisc_notify" = "1";
        "net.ipv4.conf.all.rp_filter" = "0";
        "net.ipv4.conf.default.rp_filter" = "0";
        "net.ipv4.ip_forward_update_priority" = "0";
        "net.ipv6.route.skip_notify_on_dev_down" = "1";
        "net.ipv4.fib_multipath_use_neigh" = "1";
        "net.ipv6.route.max_size" = "16384";
        "net.ipv4.neigh.default.gc_thresh1" = "1024";
        "net.ipv6.neigh.default.gc_thresh1" = "1024";
        "net.ipv4.neigh.default.gc_thresh2" = "4096";
        "net.ipv6.neigh.default.gc_thresh2" = "4096";
        "net.ipv4.neigh.default.gc_thresh3" = "8192";
        "net.ipv6.neigh.default.gc_thresh3" = "8192";
      }
    );
  };
}
