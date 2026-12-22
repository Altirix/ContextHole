# The honeypot as a systemd service, without Docker.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.contexthole;
  inherit (lib) mkOption types;
  stateDir = "/var/lib/contexthole";
  port = address: lib.toInt (lib.last (lib.splitString ":" address));

  # Lures are written to the service's own folder, so the command has to run as its user.
  command = pkgs.writeShellScriptBin "contexthole" ''
    if [ "$(${pkgs.coreutils}/bin/id -u)" != 0 ]; then
      echo "contexthole: run this with sudo" >&2
      exit 1
    fi
    export CH_DATA=${stateDir}
    ${lib.optionalString (
      cfg.publicUrl != null
    ) "export CH_PUBLIC_URL=${lib.escapeShellArg cfg.publicUrl}"}
    exec ${pkgs.util-linux}/bin/runuser -u contexthole -- ${lib.getExe cfg.package} "$@"
  '';
in
{
  options.services.contexthole = {
    enable = lib.mkEnableOption "the ContextHole honeypot";
    package = mkOption {
      type = types.package;
      description = "The ContextHole package.";
    };
    listen = mkOption {
      type = types.str;
      default = ":8080";
      description = "Address and port of the trap, which attackers reach.";
    };
    openFirewall = mkOption {
      type = types.bool;
      default = false;
      description = "Open the port of the trap. The port of the dashboard is never opened.";
    };
    dashboardListen = mkOption {
      type = types.str;
      default = "127.0.0.1:9090";
      description = "Address and port of the private dashboard. Prometheus also uses 9090 by default.";
    };
    publicUrl = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "https://escrow.example.com";
      description = "Address of the trap that lures point to. Without it, the address of each request is used.";
    };
    dashboardTokenFile = mkOption {
      type = types.nullOr types.path;
      default = null;
      example = "/run/secrets/contexthole-token";
      description = "File with the dashboard token, at least 16 characters. Without it, one is made in ${stateDir}/dashboard-token.";
    };
    webhook = {
      urlFile = mkOption {
        type = types.nullOr types.path;
        default = null;
        description = "File with the address that alerts are posted to.";
      };
      format = mkOption {
        type = types.enum [
          "json"
          "slack"
          "discord"
        ];
        default = "json";
        description = "Shape of the alerts.";
      };
    };
    trustedProxies = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "127.0.0.1/32" ];
      description = "Networks whose X-Forwarded-For is believed.";
    };
    maxDelay = mkOption {
      type = types.str;
      default = "4s";
      description = "Longest hold on a game reply.";
    };
    maxLogMegabytes = mkOption {
      type = types.ints.positive;
      default = 1024;
      description = "Size limit of the event log. New games stop when it is reached.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ command ];
    networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall [ (port cfg.listen) ];

    users.users.contexthole = {
      isSystemUser = true;
      group = "contexthole";
    };
    users.groups.contexthole = { };

    systemd.services.contexthole = {
      description = "ContextHole honeypot";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      environment = {
        CH_DATA = stateDir;
        CH_TRAP_ADDR = cfg.listen;
        CH_DASH_ADDR = cfg.dashboardListen;
        CH_WEBHOOK_FORMAT = cfg.webhook.format;
        CH_TRUSTED_PROXIES = lib.concatStringsSep "," cfg.trustedProxies;
        CH_MAX_DELAY = cfg.maxDelay;
        CH_MAX_LOG_MB = toString cfg.maxLogMegabytes;
      }
      // lib.optionalAttrs (cfg.publicUrl != null) { CH_PUBLIC_URL = cfg.publicUrl; }
      // lib.optionalAttrs (cfg.dashboardTokenFile != null) { CH_DASH_TOKEN_FILE = "%d/token"; }
      // lib.optionalAttrs (cfg.webhook.urlFile != null) { CH_WEBHOOK_URL_FILE = "%d/webhook"; };

      serviceConfig = {
        ExecStart = "${lib.getExe cfg.package} serve";
        User = "contexthole";
        Group = "contexthole";
        StateDirectory = "contexthole";
        StateDirectoryMode = "0700";
        UMask = "0077";
        LoadCredential =
          lib.optional (cfg.dashboardTokenFile != null) "token:${cfg.dashboardTokenFile}"
          ++ lib.optional (cfg.webhook.urlFile != null) "webhook:${cfg.webhook.urlFile}";
        Restart = "on-failure";
        RestartSec = 5;
        MemoryMax = "512M";
        TasksMax = 200;

        # Attackers talk to this process, so it gets nothing beyond its folder and the network.
        AmbientCapabilities = lib.mkIf (port cfg.listen < 1024) [ "CAP_NET_BIND_SERVICE" ];
        CapabilityBoundingSet = if port cfg.listen < 1024 then [ "CAP_NET_BIND_SERVICE" ] else [ "" ];
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProcSubset = "pid";
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        ProtectSystem = "strict";
        RemoveIPC = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@privileged @resources"
        ];
      };
    };
  };
}
