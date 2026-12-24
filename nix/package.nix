{
  lib,
  buildGoModule,
  version,
}:

buildGoModule {
  pname = "chhp";
  inherit version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../go.mod
      ../go.sum
      ../main.go
      ../simulate.go
      ../score.go
      ../internal
    ];
  };

  vendorHash = "sha256-N5aLNDH7O12fw6o1nWsvaUvUvjZU/qpMBQXId5Rl3no=";
  env.CGO_ENABLED = 0;
  doCheck = false; # CI runs the tests on their own, with the race detector
  ldflags = [
    "-s"
    "-w"
  ];
  # Go writes the module path into the program and names the command after it. On the server neither should lead here.
  postPatch = ''
    find . -name '*.go' -exec sed -i 's#github.com/Altirix/ContextHole#chhp#' {} +
    sed -i 's#^module .*#module chhp#' go.mod
  '';

  meta = {
    description = "Honeypot for AI attack agents";
    mainProgram = "chhp";
    platforms = lib.platforms.linux;
  };
}
