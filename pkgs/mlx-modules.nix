{
  lib,
  stdenv,
  linuxPackages,
  kernel ? linuxPackages.kernel,
  kernelModuleMakeFlags ? linuxPackages.kernelModuleMakeFlags,
  drivers ? [
    "drivers/platform/mellanox/mlx-platform.c"
    "drivers/platform/mellanox/mlxreg-hotplug.c"
    "drivers/platform/mellanox/mlxreg-io.c"
    "drivers/hwmon/mlxreg-fan.c"
    "drivers/watchdog/mlx_wdt.c"
  ],
  extraDrivers ? [ ],
}:
let
  allDrivers = drivers ++ extraDrivers;
  moduleNames = map (p: lib.removeSuffix ".c" (baseNameOf p)) allDrivers;
in
assert lib.assertMsg (allDrivers != [ ]) "mlx-modules: drivers list must not be empty";
stdenv.mkDerivation {
  pname = "mlx-modules";
  version = kernel.version;
  src = kernel.src;

  nativeBuildInputs = kernel.moduleBuildDependencies;
  hardeningDisable = [ "pic" ];
  enableParallelBuilding = true;

  # Extract only the standalone SN2410 drivers gated behind CONFIG_MELLANOX_PLATFORM
  # (which itself adds no kernel code) so systems stay on the cached stock NixOS kernel.
  unpackPhase = ''
    runHook preUnpack
    mkdir -p _src
    tar -xf "$src" -C _src --wildcards \
      ${lib.concatMapStringsSep " \\\n      " (p: lib.escapeShellArg "*/${p}") allDrivers}
    for rel in ${lib.escapeShellArgs allDrivers}; do
      matches=( _src/*/"$rel" )
      if [ "''${#matches[@]}" -ne 1 ] || [ ! -f "''${matches[0]}" ]; then
        echo "mlx-modules: expected exactly one match for $rel in kernel.src" >&2
        exit 1
      fi
      cp "''${matches[0]}" "./$(basename "$rel")"
    done
    rm -rf _src
    cat > Makefile <<'EOF'
${lib.concatMapStringsSep "\n" (name: "obj-m += ${name}.o") moduleNames}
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

  passthru = {
    expectedModules = moduleNames;
  };

  meta = {
    description = "Out-of-tree Mellanox SN2410 platform, hwmon, and watchdog kernel modules built from kernel.src";
    license = lib.licenses.gpl2Only;
    platforms = [ "x86_64-linux" ];
  };
}
