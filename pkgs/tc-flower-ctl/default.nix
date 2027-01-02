{
  lib,
  stdenvNoCC,
  python3,
  iproute2,
  makeWrapper,
}:
stdenvNoCC.mkDerivation {
  pname = "tc-flower-ctl";
  version = "0.2.0";
  src = ./.;

  nativeBuildInputs = [
    python3
    makeWrapper
  ];

  doCheck = true;
  checkPhase = ''
    runHook preCheck
    python3 -m unittest discover -s tests -v
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p "$out/lib/tc-flower-ctl" "$out/bin"
    cp -r tc_flower_ctl "$out/lib/tc-flower-ctl/"
    makeWrapper "${python3}/bin/python3" "$out/bin/tc-flower-ctl" \
      --set PYTHONPATH "$out/lib/tc-flower-ctl" \
      --prefix PATH : "${lib.makeBinPath [ iproute2 ]}" \
      --add-flags "-s -m tc_flower_ctl.cli"
    runHook postInstall
  '';

  meta = {
    description = "Declarative tc flower reconciler and Prometheus metrics exporter";
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
    mainProgram = "tc-flower-ctl";
  };
}
