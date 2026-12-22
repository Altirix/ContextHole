{
  lib,
  buildGoModule,
  version,
}:

buildGoModule {
  pname = "contexthole";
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
  # The command is named after the module path, which has capitals.
  postInstall = "mv $out/bin/ContextHole $out/bin/contexthole";

  meta = {
    description = "Honeypot for AI attack agents";
    mainProgram = "contexthole";
    platforms = lib.platforms.linux;
  };
}
