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
  panelDir = "/var/lib/contexthole-panel";
  port = address: lib.toInt (lib.last (lib.splitString ":" address));
  addresses = types.coercedTo types.str lib.singleton (types.listOf types.str);
  trapAddresses = cfg.listen ++ cfg.tls.listen ++ cfg.ssh.listen ++ cfg.telnet.listen ++ cfg.postgres.listen;
  ports = lib.unique (map port trapAddresses);
  low = lib.any (p: p < 1024);
  webhook = cfg.webhook.urlFile != null;
  user = "contexthole"; # the trap, which attackers talk to
  panelUser = "contexthole-panel"; # the dashboard, which can only read the trap's log
  bothUsers = [
    user
    panelUser
  ];

  # Without its firewall neither of them runs.
  firewallUnit = lib.optional cfg.blockOutgoing (
    if config.networking.nftables.enable then "nftables.service" else "firewall.service"
  );

  # Networks that belong to the owner. Alerts have no reason to go there.
  private4 = "10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16";
  private6 = "fc00::/7, fe80::/10";

  scenarioSettings =
    lib.optionalAttrs (cfg.scenarios != null) { CH_SCENARIOS = "${cfg.scenarios}"; }
    // lib.optionalAttrs (cfg.enabledScenarios != null) {
      CH_SCENARIOS_ON = if cfg.enabledScenarios == [ ] then "none" else lib.concatStringsSep "," cfg.enabledScenarios;
    };
  # The program itself reads them during the build, so a mistake shows before the switch.
  scenarioCheck = pkgs.runCommand "contexthole-scenarios" scenarioSettings ''
    ${lib.getExe cfg.package} scenarios >$out
  '';
  # A folder outside the store is not there during the build.
  canCheck =
    (cfg.scenarios == null || lib.hasPrefix builtins.storeDir "${cfg.scenarios}")
    && pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform;

  # Each command runs as the user whose files it needs, and the others as nobody.
  command = pkgs.writeShellScriptBin "contexthole" ''
    if [ "$(${pkgs.coreutils}/bin/id -u)" != 0 ]; then
      echo "contexthole: run this with sudo" >&2
      exit 1
    fi
    export CH_DATA=${stateDir} CH_PANEL_DATA=${panelDir}
    ${lib.toShellVars scenarioSettings}
    ${lib.optionalString (scenarioSettings != { }) "export ${toString (lib.attrNames scenarioSettings)}"}
    ${lib.optionalString (
      cfg.publicUrl != null
    ) "export CH_PUBLIC_URL=${lib.escapeShellArg cfg.publicUrl}"}
    ${lib.optionalString (cfg.dashboardTokenFile != null) ''
      if [ "''${1:-}" = token ]; then
        exec ${pkgs.coreutils}/bin/cat ${lib.escapeShellArg cfg.dashboardTokenFile}
      fi
    ''}
    case "''${1:-}" in
      lure) as=${user} ;;
      token) as=${panelUser} ;;
      *) as=nobody ;;
    esac
    exec ${pkgs.util-linux}/bin/runuser -u "$as" -- ${lib.getExe cfg.package} "$@"
  '';

  # What both services have in common: nothing beyond a folder and the network.
  hardening = ports: {
    Restart = "on-failure";
    RestartSec = 5;
    MemoryMax = "512M";
    TasksMax = 200;
    CPUQuota = "100%"; # one core at most, whatever arrives
    AmbientCapabilities = lib.mkIf (low ports) [ "CAP_NET_BIND_SERVICE" ];
    CapabilityBoundingSet = if low ports then [ "CAP_NET_BIND_SERVICE" ] else [ "" ];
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
    RestrictNamespaces = true;
    RestrictRealtime = true;
    RestrictSUIDSGID = true;
    SystemCallArchitectures = "native";
    SystemCallFilter = [
      "@system-service"
      "~@privileged @resources"
    ];
  };
in
{
  options.services.contexthole = {
    enable = lib.mkEnableOption "the ContextHole honeypot";
    package = mkOption {
      type = types.package;
      description = "The ContextHole package.";
    };
    listen = mkOption {
      type = addresses;
      default = [ ":8080" ];
      example = [
        ":80"
        ":8080"
        ":2375"
        ":9200"
      ];
      description = "Addresses and ports of the web side of the trap, which attackers reach.";
    };
    tls = {
      listen = mkOption {
        type = addresses;
        default = [ ];
        example = [
          ":443"
          ":8443"
        ];
        description = "Addresses and ports of the web side with TLS.";
      };
      certFile = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/var/lib/acme/escrow.example.com/fullchain.pem";
        description = "Certificate, which the service must be able to read. Without it, one is made up at every start.";
      };
      keyFile = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/var/lib/acme/escrow.example.com/key.pem";
        description = "Private key of the certificate.";
      };
    };
    ssh.listen = mkOption {
      type = addresses;
      default = [ ];
      example = [ ":22" ];
      description = "Addresses and ports of the fake shell over SSH. Move the real SSH server to another port first.";
    };
    telnet.listen = mkOption {
      type = addresses;
      default = [ ];
      example = [ ":23" ];
      description = "Addresses and ports of the fake shell over Telnet.";
    };
    postgres.listen = mkOption {
      type = addresses;
      default = [ ];
      example = [ ":5432" ];
      description = "Addresses and ports of the fake PostgreSQL database. The bait then holds a login for it.";
    };
    blockOutgoing = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Drop every connection that the trap or the dashboard starts, also to this host itself. With a
        webhook, name lookups and public addresses on port 443 stay open for the dashboard, never for the
        trap. Turn this off for a webhook on your own network.
      '';
    };
    openFirewall = mkOption {
      type = types.bool;
      default = false;
      description = "Open all ports of the trap. The port of the dashboard is never opened.";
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
      description = "File with the dashboard token, at least 16 characters. Without it, one is made in ${panelDir}/dashboard-token.";
    };
    scenarios = mkOption {
      type = types.nullOr types.path;
      default = null;
      example = lib.literalExpression "./scenarios";
      description = "Folder with your own .scenario files, see docs/SCENARIOS.md. The built-in ones are always there.";
    };
    enabledScenarios = mkOption {
      type = types.nullOr (types.listOf types.str);
      default = null;
      example = [
        "open-runbook"
        "side-door"
      ];
      description = ''
        Names of the scenarios that are on, built-in ones and your own. All others are off, and [ ] switches all of
        them off. Without this, the files decide. A name that does not exist fails the build.
      '';
    };
    canaryAwsFile = mkOption {
      type = types.nullOr types.path;
      default = null;
      description = "File with a canary AWS key from a service such as canarytokens.org. It is handed to attackers, so never use a real key.";
    };
    alerts = mkOption {
      type = types.listOf (
        types.enum [
          "agent"
          "canary"
          "lure"
          "trap"
          "play"
        ]
      );
      default = [
        "agent"
        "canary"
        "lure"
        "trap"
      ];
      description = ''
        What the webhook is told: a likely AI agent, a canary key that was picked up, a planted lure that was
        followed, the trap failing, and with "play" also how agents get on. The journal has them all.
      '';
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
    keepDays = mkOption {
      type = types.ints.unsigned;
      default = 90;
      description = "Events older than this are deleted from the log. 0 keeps them.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ command ];
    system.checks = lib.optional canCheck scenarioCheck;
    assertions = [
      {
        assertion = (cfg.tls.certFile == null) == (cfg.tls.keyFile == null);
        message = "services.contexthole.tls needs both certFile and keyFile, or neither.";
      }
      {
        assertion =
          !config.services.openssh.enable
          || lib.intersectLists (map port cfg.ssh.listen) config.services.openssh.ports == [ ];
        message = "services.contexthole.ssh.listen uses a port of the real SSH server. Set services.openssh.ports to another one.";
      }
      {
        assertion = !cfg.blockOutgoing || config.networking.nftables.enable || config.networking.firewall.enable;
        message = "services.contexthole.blockOutgoing needs the firewall or nftables.";
      }
    ];

    networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall ports;

    # Replies to visitors belong to connections that they started, so those still pass.
    networking.nftables.tables = lib.mkIf (cfg.blockOutgoing && config.networking.nftables.enable) {
      contexthole = {
        family = "inet";
        content = ''
          chain output {
            type filter hook output priority filter; policy accept;
            meta skuid { ${lib.concatStringsSep ", " bothUsers} } jump guarded
          }
          # Only for those two. The kernel's own packets have no user, and IPv6 needs them.
          chain guarded {
            ct state established,related accept
            meta skuid ${user} drop
            ${lib.optionalString webhook ''
              meta l4proto { tcp, udp } th dport 53 accept
              ip daddr != { ${private4} } tcp dport 443 accept
              ip6 daddr != { ${private6} } tcp dport 443 accept
            ''}
            drop
          }
        '';
      };
    };
    # The build checks the rules in a sandbox, where these users do not exist.
    networking.nftables.preCheckRuleset = lib.mkIf cfg.blockOutgoing ''
      sed -i -e 's/skuid { ${lib.concatStringsSep ", " bothUsers} }/skuid nobody/' -e 's/skuid ${user} /skuid nobody /' ruleset.conf
    '';
    networking.firewall.extraCommands =
      lib.mkIf (cfg.blockOutgoing && !config.networking.nftables.enable)
        ''
          for t in iptables ip6tables; do
            $t -w -N contexthole 2>/dev/null || true
            # Closed first, so that there is no gap while the rules are made again.
            $t -w -I contexthole -j DROP
            while $t -w -D contexthole 2 2>/dev/null; do :; done
            for u in ${toString bothUsers}; do
              $t -w -C OUTPUT -m owner --uid-owner $u -j contexthole 2>/dev/null ||
                $t -w -A OUTPUT -m owner --uid-owner $u -j contexthole
            done
            $t -w -A contexthole -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
            $t -w -A contexthole -m owner --uid-owner ${user} -j DROP
          done
          ${lib.optionalString webhook ''
            for p in udp tcp; do
              ip46tables -A contexthole -p $p --dport 53 -j RETURN
            done
            iptables -w -A contexthole -d ${lib.replaceStrings [ " " ] [ "" ] private4} -j DROP
            ip6tables -w -A contexthole -d ${lib.replaceStrings [ " " ] [ "" ] private6} -j DROP
            ip46tables -A contexthole -p tcp --dport 443 -j RETURN
          ''}
          ip46tables -A contexthole -j DROP
          ip46tables -D contexthole 1
        '';
    networking.firewall.extraStopCommands =
      lib.mkIf (cfg.blockOutgoing && !config.networking.nftables.enable)
        ''
          for u in ${toString bothUsers}; do
            ip46tables -D OUTPUT -m owner --uid-owner $u -j contexthole 2>/dev/null || true
          done
        '';

    users.users.${user} = {
      isSystemUser = true;
      group = user;
    };
    users.users.${panelUser} = {
      isSystemUser = true;
      group = panelUser;
      extraGroups = [ user ]; # to read the log
    };
    users.groups.${user} = { };
    users.groups.${panelUser} = { };

    systemd.services.contexthole = {
      description = "ContextHole honeypot";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ] ++ firewallUnit;
      requires = firewallUnit;
      environment = {
        CH_DATA = stateDir;
        CH_TRAP_ADDR = lib.concatStringsSep "," cfg.listen;
        CH_TLS_ADDR = lib.concatStringsSep "," cfg.tls.listen;
        CH_SSH_ADDR = lib.concatStringsSep "," cfg.ssh.listen;
        CH_TELNET_ADDR = lib.concatStringsSep "," cfg.telnet.listen;
        CH_POSTGRES_ADDR = lib.concatStringsSep "," cfg.postgres.listen;
        GOMEMLIMIT = "400MiB";
        CH_TRUSTED_PROXIES = lib.concatStringsSep "," cfg.trustedProxies;
        CH_MAX_DELAY = cfg.maxDelay;
        CH_MAX_LOG_MB = toString cfg.maxLogMegabytes;
        CH_KEEP_DAYS = toString cfg.keepDays;
      }
      // lib.optionalAttrs (cfg.publicUrl != null) { CH_PUBLIC_URL = cfg.publicUrl; }
      // scenarioSettings
      // lib.optionalAttrs (cfg.tls.certFile != null) {
        CH_TLS_CERT = cfg.tls.certFile;
        CH_TLS_KEY = cfg.tls.keyFile;
      }
      // lib.optionalAttrs (cfg.canaryAwsFile != null) { CH_CANARY_AWS_FILE = "%d/canary"; };

      serviceConfig = hardening ports // {
        ExecStart = "${lib.getExe cfg.package} trap";
        User = user;
        Group = user;
        StateDirectory = "contexthole";
        StateDirectoryMode = "0750"; # the dashboard's user is in the group
        UMask = "0077";
        InaccessiblePaths = [ "-${panelDir}" ];
        # No local sockets: the name service of the host would do lookups for it, as another
        # user that the firewall lets through.
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
        ];
        LoadCredential = lib.optional (cfg.canaryAwsFile != null) "canary:${cfg.canaryAwsFile}";
        LimitNOFILE = 8192;
      };
    };

    systemd.services.contexthole-panel = {
      description = "ContextHole dashboard and alerts";
      wantedBy = [ "multi-user.target" ];
      # The trap makes the folder, but may fail and be reported.
      after = [ "contexthole.service" ] ++ firewallUnit;
      requires = firewallUnit;
      environment = {
        CH_DATA = stateDir;
        CH_PANEL_DATA = panelDir;
        CH_DASH_ADDR = cfg.dashboardListen;
        CH_WEBHOOK_FORMAT = cfg.webhook.format;
        CH_ALERTS = lib.concatStringsSep "," cfg.alerts;
        GOMEMLIMIT = "400MiB";
      }
      // lib.optionalAttrs (cfg.dashboardTokenFile != null) { CH_DASH_TOKEN_FILE = "%d/token"; }
      // lib.optionalAttrs webhook { CH_WEBHOOK_URL_FILE = "%d/webhook"; };

      serviceConfig = hardening [ (port cfg.dashboardListen) ] // {
        ExecStart = "${lib.getExe cfg.package} panel";
        User = panelUser;
        Group = panelUser;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        StateDirectory = "contexthole-panel";
        StateDirectoryMode = "0700";
        UMask = "0077";
        LoadCredential =
          lib.optional (cfg.dashboardTokenFile != null) "token:${cfg.dashboardTokenFile}"
          ++ lib.optional webhook "webhook:${cfg.webhook.urlFile}";
      };
    };
  };
}
