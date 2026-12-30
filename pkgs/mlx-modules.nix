{
  lib,
  stdenv,
  linuxPackages,
  kernel ? linuxPackages.kernel,
  kernelModuleMakeFlags ? linuxPackages.kernelModuleMakeFlags,
}:
stdenv.mkDerivation {
  pname = "mlx-modules";
  version = kernel.version;
  src = kernel.src;

  nativeBuildInputs = kernel.moduleBuildDependencies;
  hardeningDisable = [ "pic" ];
  enableParallelBuilding = true;

  # Extract only the 8 standalone drivers gated behind CONFIG_MELLANOX_PLATFORM
  # (which itself adds no kernel code) so systems stay on the cached stock NixOS kernel.
  unpackPhase = ''
    runHook preUnpack
    tar -xf "$src" --wildcards --strip-components=4 \
      "*/drivers/platform/mellanox/mlx-platform.c" \
      "*/drivers/platform/mellanox/mlxreg-dpu.c" \
      "*/drivers/platform/mellanox/mlxreg-hotplug.c" \
      "*/drivers/platform/mellanox/mlxreg-io.c" \
      "*/drivers/platform/mellanox/mlxreg-lc.c" \
      "*/drivers/platform/mellanox/nvsw-sn2201.c"
    tar -xf "$src" --wildcards --strip-components=3 \
      "*/drivers/hwmon/mlxreg-fan.c" \
      "*/drivers/watchdog/mlx_wdt.c"
    cat > Makefile <<EOF
obj-m += mlx-platform.o
obj-m += mlxreg-dpu.o
obj-m += mlxreg-hotplug.o
obj-m += mlxreg-io.o
obj-m += mlxreg-lc.o
obj-m += nvsw-sn2201.o
obj-m += mlxreg-fan.o
obj-m += mlx_wdt.o
EOF
    runHook postUnpack
  '';

  makeFlags = kernelModuleMakeFlags ++ [
    "-C"
    "${kernel.dev}/lib/modules/${kernel.modDirVersion}/build"
    "M=$(PWD)"
  ];

  buildFlags = [ "modules" ];

  installFlags = [
    "INSTALL_MOD_PATH=$(out)"
    "INSTALL_MOD_DIR=extra"
  ];
  installTargets = [ "modules_install" ];

  meta = {
    description = "Out-of-tree Mellanox platform, hwmon, and watchdog kernel modules built from kernel.src";
    license = lib.licenses.gpl2Only;
    platforms = [ "x86_64-linux" ];
  };
}
