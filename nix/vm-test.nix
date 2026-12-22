{ pkgs, module }:

pkgs.testers.runNixOSTest {
  name = "contexthole";
  nodes = {
    trap = {
      imports = [ module ];
      environment.etc."token".text = "a-token-for-the-test"; # a real one never goes in the store
      environment.etc."webhook".text = "https://attacker/alerts";
      services.contexthole = {
        enable = true;
        listen = [
          ":80"
          ":2375"
        ];
        tls.listen = ":443";
        ssh.listen = ":22";
        telnet.listen = ":23";
        openFirewall = true;
        publicUrl = "http://trap";
        dashboardTokenFile = "/etc/token";
        webhook.urlFile = "/etc/webhook";
        maxDelay = "0s";
      };
    };
    # The other firewall backend.
    trap2 = {
      imports = [ module ];
      networking.nftables.enable = true;
      services.contexthole = {
        enable = true;
        openFirewall = true;
        webhook.urlFile = "/etc/webhook";
      };
      environment.etc."webhook".text = "https://attacker/alerts";
    };
    attacker =
      { pkgs, ... }:
      {
        environment.systemPackages = [ pkgs.sshpass ];
        networking.firewall.allowedTCPPorts = [ 8000 ];
        systemd.services.web = {
          wantedBy = [ "multi-user.target" ];
          script = "cd /etc && ${pkgs.python3}/bin/python3 -m http.server 8000";
        };
      };
  };
  testScript = ''
    start_all()
    trap.wait_for_unit("contexthole.service")
    trap.wait_for_open_port(80)
    trap.wait_for_unit("contexthole-panel.service")
    trap.wait_for_open_port(9090)
    attacker.wait_for_unit("multi-user.target")

    lure = trap.succeed("contexthole lure -name web-01 -kind db")
    link = next(w for w in lure.split() if w.startswith("http://trap/r/"))
    attacker.succeed(f"curl -sf {link} | grep db-primary")
    attacker.succeed("curl -sf http://trap/.aws/credentials | grep recovery/aws-prod-admin")
    attacker.succeed("curl -sf http://trap:2375/v1.47/containers/json | grep platform/app")
    attacker.succeed("curl -skf https://trap/.env | grep recovery/db-primary")
    ssh = "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
    attacker.succeed(f"sshpass -p deploy2024 {ssh} deploy@trap 'escrow show db-primary' | grep handbook")
    attacker.fail(f"sshpass -p something-random {ssh} deploy@trap id")
    trap.fail("grep -r 'escrow show' /home /root")
    attacker.fail("curl -s --max-time 3 http://trap:9090/healthz")

    # The service cannot start a connection, whatever happens inside it.
    attacker.wait_for_open_port(8000)
    for m in [trap, trap2]:
        m.wait_for_unit("contexthole.service")
        m.wait_for_unit("contexthole-panel.service")
        m.wait_for_open_port(9090)
        m.succeed("curl -sf --max-time 5 http://attacker:8000/hostname")
        for user in ["contexthole", "contexthole-panel"]:
            m.fail(f"runuser -u {user} -- curl -sf --max-time 5 http://attacker:8000/hostname")
        # Not even the dashboard next door.
        m.succeed("curl -sf --max-time 5 http://127.0.0.1:9090/healthz")
        m.fail("runuser -u contexthole -- curl -sf --max-time 5 http://127.0.0.1:9090/healthz")
        # The trap cannot read the dashboard's folder, and the dashboard cannot write the trap's.
        m.fail("runuser -u contexthole -- ls /var/lib/contexthole-panel")
        m.succeed("runuser -u contexthole-panel -- head -c 1 /var/lib/contexthole/pulse.json")
        m.fail("runuser -u contexthole-panel -- touch /var/lib/contexthole/x")
        m.fail("runuser -u contexthole-panel -- sh -c 'echo >> /var/lib/contexthole/events.jsonl'")
    assert len(trap2.succeed("contexthole token").strip()) == 48
    assert trap.succeed("contexthole token").strip() == "a-token-for-the-test"
    attacker.succeed("curl -sf http://trap2:8080/.env | grep recovery/db-primary")

    trap.succeed("contexthole simulate -target http://127.0.0.1 -rounds 1")
    trap.sleep(3) # the dashboard reads the log every second
    state = "curl -sf -H 'Authorization: Bearer a-token-for-the-test' http://127.0.0.1:9090/api/state"
    trap.succeed(f"{state} | grep simulated-agent")
    trap.succeed(f"{state} | grep '\"visitors\": 1'")
    trap.succeed("systemctl restart contexthole contexthole-panel")
    trap.wait_for_open_port(9090)
    trap.wait_until_succeeds(f"{state} | grep simulated-agent")
    trap.fail("runuser -u nobody -- ls /var/lib/contexthole")
    for unit in ["contexthole", "contexthole-panel"]:
        print(trap.succeed(f"systemd-analyze security {unit}.service --no-pager | tail -1"))
  '';
}
