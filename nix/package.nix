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
      ../main.go
      ../simulate.go
      ../internal
    ];
  };

  vendorHash = null; # no dependencies
  env.CGO_ENABLED = 0;
  ldflags = [
    "-s"
    "-w"
  ];
  # The command is named after the module path, which has capitals.
  postInstall = "mv $out/bin/ContextHole $out/bin/contexthole";

  meta = {
    description = "Arcade honeypot for AI attack agents";
    mainProgram = "contexthole";
    platforms = lib.platforms.linux;
  };
}
