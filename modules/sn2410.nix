{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.hardware.mellanox.sn2410;

  safeAttrName = name: builtins.match "[A-Za-z0-9_.-]+" name != null;

  fancontrolScript = pkgs.writeShellApplication {
    name = "sn2410-fancontrol";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.gnused
      pkgs.lm_sensors
    ];
    text = ''
      hwmon_name=${lib.escapeShellArg cfg.fancontrol.hwmonName}
      pwm_attr=${lib.escapeShellArg cfg.fancontrol.pwm}
      temp_attr=${lib.escapeShellArg cfg.fancontrol.tempInput}
      deadline=$((SECONDS + ${toString cfg.fancontrol.waitTimeout}))

      # lm_sensors' fancontrol refuses to start if /run/fancontrol.pid is left behind
      # after SIGKILL/OOM. Clean up a stale pidfile if its PID is no longer fancontrol.
      pidfile="/run/fancontrol.pid"
      if [ -f "$pidfile" ]; then
        old_pid=$(tr -dc '0-9' < "$pidfile" || true)
        if [ -z "$old_pid" ] \
          || ! kill -0 "$old_pid" 2>/dev/null \
          || ! tr '\0' ' ' < "/proc/$old_pid/cmdline" 2>/dev/null | grep -q "fancontrol"; then
          rm -f "$pidfile"
        fi
      fi

      hwmon=""
      while true; do
        for dir in /sys/class/hwmon/hwmon*; do
          [ -d "$dir" ] || continue
          if [ -r "$dir/name" ] \
            && [ "$(cat "$dir/name")" = "$hwmon_name" ] \
            && [ -w "$dir/$pwm_attr" ] \
            && [ -r "$dir/$temp_attr" ]; then
            hwmon=$(basename "$dir")
            break
          fi
        done
        if [ -n "$hwmon" ]; then
          break
        fi
        if [ "$SECONDS" -ge "$deadline" ]; then
          echo "sn2410-fancontrol: timed out waiting for hwmon '$hwmon_name' with writable $pwm_attr and readable $temp_attr" >&2
          exit 1
        fi
        sleep 0.5
      done

      devpath=""
      if [ -h "/sys/class/hwmon/$hwmon/device" ]; then
        devpath=$(readlink -f "/sys/class/hwmon/$hwmon/device" | sed 's|^/sys/||')
      fi
      devname=$(tr ' \t=' '___' < "/sys/class/hwmon/$hwmon/name")
      conf="/run/sn2410-fancontrol/fancontrol.conf"

      {
        echo "INTERVAL=${toString cfg.fancontrol.interval}"
        if [ -n "$devpath" ]; then
          echo "DEVPATH=$hwmon=$devpath"
        fi
        echo "DEVNAME=$hwmon=$devname"
        echo "FCTEMPS=$hwmon/$pwm_attr=$hwmon/$temp_attr"
        echo "FCFANS=$hwmon/$pwm_attr="
        echo "MINTEMP=$hwmon/$pwm_attr=${toString cfg.fancontrol.minTemp}"
        echo "MAXTEMP=$hwmon/$pwm_attr=${toString cfg.fancontrol.maxTemp}"
        echo "MINSTART=$hwmon/$pwm_attr=${toString cfg.fancontrol.minStart}"
        echo "MINSTOP=$hwmon/$pwm_attr=${toString cfg.fancontrol.minStop}"
        echo "MINPWM=$hwmon/$pwm_attr=${toString cfg.fancontrol.minPwm}"
      } > "$conf"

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
      explicit_dev=${lib.escapeShellArg (if cfg.cpuTrapPolicer.device != null then cfg.cpuTrapPolicer.device else "")}
      policer_id=${toString cfg.cpuTrapPolicer.policerId}
      deadline=$((SECONDS + ${toString cfg.cpuTrapPolicer.waitTimeout}))

      dev="$explicit_dev"
      while true; do
        if [ -z "$explicit_dev" ]; then
          dev=$(devlink -j dev info 2>/dev/null \
            | jq -r '[.info // {} | to_entries[] | select(.value.driver == "mlxsw_spectrum") | .key] | first // empty' || true)
        fi
        if [ -n "$dev" ] && devlink trap policer show "$dev" policer "$policer_id" >/dev/null 2>&1; then
          break
        fi
        if [ "$SECONDS" -ge "$deadline" ]; then
          if [ -n "$explicit_dev" ]; then
            echo "sn2410-devlink-policer: timed out waiting for devlink device '$explicit_dev' policer $policer_id" >&2
          else
            echo "sn2410-devlink-policer: timed out waiting for mlxsw_spectrum devlink device policer $policer_id" >&2
          fi
          exit 1
        fi
        sleep 0.5
      done

      exec devlink trap policer set "$dev" \
        policer "$policer_id" \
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
        type = lib.types.nullOr lib.types.nonEmptyStr;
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
        default = 30;
        description = "Seconds to wait for the `mlxsw_spectrum` devlink device and trap policer to appear at boot.";
      };
    };

    fancontrol = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Run `fancontrol` against the dynamically discovered `mlxsw` hwmon device.";
      };
      hwmonName = lib.mkOption {
        type = lib.types.nonEmptyStr;
        default = "mlxsw";
        description = "Expected `/sys/class/hwmon/hwmon*/name` value for the switch ASIC hwmon.";
      };
      pwm = lib.mkOption {
        type = lib.types.nonEmptyStr;
        default = "pwm1";
        description = "PWM control attribute name under the discovered hwmon directory.";
      };
      tempInput = lib.mkOption {
        type = lib.types.nonEmptyStr;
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
        description = "Minimum PWM value below which fans stop (must satisfy `minPwm <= minStop < 255`).";
      };
      minPwm = lib.mkOption {
        type = lib.types.ints.between 0 255;
        default = 0;
        description = "PWM floor below `minTemp` (must satisfy `minPwm <= minStop < 255`).";
      };
      waitTimeout = lib.mkOption {
        type = lib.types.ints.positive;
        default = 30;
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
      {
        assertion = !cfg.fancontrol.enable || cfg.fancontrol.minPwm <= cfg.fancontrol.minStop;
        message = "hardware.mellanox.sn2410.fancontrol: minPwm must be <= minStop";
      }
      {
        assertion = !cfg.fancontrol.enable || (cfg.fancontrol.minStop < 255 && cfg.fancontrol.minPwm < 255);
        message = "hardware.mellanox.sn2410.fancontrol: minStop and minPwm must be < 255";
      }
      {
        assertion =
          !cfg.fancontrol.enable
          || (safeAttrName cfg.fancontrol.pwm && safeAttrName cfg.fancontrol.tempInput);
        message = "hardware.mellanox.sn2410.fancontrol: pwm and tempInput must be plain sysfs attribute names ([A-Za-z0-9_.-]+)";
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
