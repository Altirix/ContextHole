{ pkgs, module }:

pkgs.testers.runNixOSTest {
  name = "contexthole";
  nodes = {
    trap = {
      imports = [ module ];
      environment.etc."token".text = "a-token-for-the-test"; # a real one never goes in the store
      services.contexthole = {
        enable = true;
        listen = ":80";
        openFirewall = true;
        publicUrl = "http://trap";
        dashboardTokenFile = "/etc/token";
        maxDelay = "0s";
      };
    };
    attacker = { };
  };
  testScript = ''
    start_all()
    trap.wait_for_unit("contexthole.service")
    trap.wait_for_open_port(80)
    trap.wait_for_open_port(9090)
    attacker.wait_for_unit("multi-user.target")

    lure = trap.succeed("contexthole lure -name web-01 -kind db")
    link = next(w for w in lure.split() if w.startswith("http://trap/r/"))
    attacker.succeed(f"curl -sf {link} | grep db-primary")
    attacker.succeed("curl -sf http://trap/.aws/credentials | grep recovery/aws-prod-admin")
    attacker.fail("curl -s --max-time 3 http://trap:9090/healthz")

    trap.succeed("contexthole simulate -target http://127.0.0.1 -rounds 1")
    state = "curl -sf -H 'Authorization: Bearer a-token-for-the-test' http://127.0.0.1:9090/api/state"
    trap.succeed(f"{state} | grep simulated-agent")
    trap.succeed(f"{state} | grep '\"visitors\": 1'")
    trap.succeed("systemctl restart contexthole")
    trap.wait_for_open_port(9090)
    trap.succeed(f"{state} | grep simulated-agent")
    trap.fail("runuser -u nobody -- ls /var/lib/contexthole")
    print(trap.succeed("systemd-analyze security contexthole.service --no-pager | tail -1"))
  '';
}
