# The trap on one machine and the dashboard on another, with both firewall backends.
{ pkgs, module }:

let
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;
  dashboard =
    { nodes, ... }:
    {
      imports = [ module ];
      environment.etc."pull-key" = {
        source = keys.snakeOilEd25519PrivateKey; # a real one never goes in the store
        mode = "0600";
      };
      services.contexthole = {
        enable = true;
        pull = {
          address = nodes.vps.networking.primaryIPAddress;
          hostKey = keys.snakeOilPublicKey;
          keyFile = "/etc/pull-key";
        };
      };
    };
in
pkgs.testers.runNixOSTest {
  name = "contexthole-apart";
  nodes = {
    vps =
      { ... }:
      {
        imports = [ module ];
        environment.etc."host-key" = {
          source = keys.snakeOilPrivateKey;
          mode = "0600";
        };
        services.openssh = {
          enable = true;
          ports = [ 52022 ];
          hostKeys = [
            {
              path = "/etc/host-key";
              type = "ecdsa";
            }
          ];
        };
        services.contexthole = {
          enable = true;
          openFirewall = true;
          listen = [ ":80" ];
          ssh.listen = [ ":22" ];
          maxDelay = "0s";
          send.keys = [ keys.snakeOilEd25519PublicKey ];
        };
      };
    lab =
      { ... }:
      {
        imports = [ dashboard ];
        services.contexthole.dashboardListen = "0.0.0.0:9090";
      };
    lab2 =
      { ... }:
      {
        imports = [ dashboard ];
        networking.nftables.enable = true;
      };
  };
  testScript =
    { nodes, ... }:
    ''
      server = "${nodes.vps.networking.primaryIPAddress}"
      address = "${nodes.lab.networking.primaryIPAddress}"
      start_all()
      vps.wait_for_unit("contexthole.service")
      vps.wait_for_open_port(80)
      vps.wait_for_open_port(52022)
      vps.fail("systemctl cat contexthole-panel")
      vps.succeed("contexthole lure -name web-01 -kind db -url http://vps")
      vps.succeed("contexthole simulate -target http://127.0.0.1 -rounds 1")
      for m in [lab, lab2]:
          m.wait_for_unit("contexthole-pull.service")
          m.wait_for_unit("contexthole-panel.service")
          m.wait_for_open_port(9090)
          m.fail("systemctl cat contexthole")

      def state(m):
          return f"curl -sf -H 'Authorization: Bearer {m.succeed('contexthole token').strip()}' http://127.0.0.1:9090/api/state"

      for m in [lab, lab2]:
          m.wait_until_succeeds(f"{state(m)} | grep simulated-agent", timeout=60)
          m.succeed(f"{state(m)} | grep web-01")
          m.succeed(f"{state(m)} | grep '\"trap_down\": false'")
          m.succeed(f"{state(m)} | grep '\"link_down\": \"\"'")
          # The dashboard can read the copy and not write it. Neither it nor the copying gets anywhere else.
          copy = "/var/lib/contexthole-copy"
          m.succeed(f"runuser -u contexthole-panel -- head -c 1 {copy}/events.jsonl")
          m.fail(f"runuser -u contexthole-panel -- touch {copy}/x")
          m.fail("runuser -u contexthole-pull -- ls /var/lib/contexthole-panel")
          m.succeed(f"curl -s --max-time 20 http://{server}/ -o /dev/null")
          for user in ["contexthole-panel", "contexthole-pull"]:
              m.fail(f"runuser -u {user} -- curl -s --max-time 5 http://{server}/ -o /dev/null")
              m.fail(f"runuser -u {user} -- curl -s --max-time 5 http://127.0.0.1:9090/healthz")
          m.fail(f"runuser -u contexthole-panel -- timeout 5 bash -c 'echo > /dev/tcp/{server}/52022'")
          m.succeed(f"runuser -u contexthole-pull -- timeout 20 bash -c 'echo > /dev/tcp/{server}/52022'")
          m.fail("contexthole lure -name x -kind db -url http://vps")
          print(m.succeed("systemd-analyze security contexthole-pull.service --no-pager | tail -1"))

      # The key starts one command, whatever it asks for.
      lab.succeed("install -m 600 /etc/pull-key /root/key")
      ssh = "ssh -i /root/key -p 52022 -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o ExitOnForwardFailure=yes"
      to = "contexthole-send@vps"
      lab.succeed(f"echo '{{}}' | {ssh} {to} 'cat /etc/passwd' > /tmp/out")
      lab.succeed("head -1 /tmp/out | grep '\"next\"'")
      lab.fail("grep root: /tmp/out")
      lab.fail(f"echo id | {ssh} {to}")
      lab.fail(f"{ssh} -tt {to} < /dev/null | grep '\\$'")
      lab.fail(f"timeout 10 {ssh} -N -R 9999:127.0.0.1:9090 {to}")
      lab.fail(f"echo 'get /etc/passwd /tmp/stolen' | timeout 10 sftp -i /root/key -P 52022 -o StrictHostKeyChecking=no {to} && test -s /tmp/stolen")
      lab.execute(f"{ssh} -N -L 8888:127.0.0.1:52022 {to} >/dev/null 2>&1 & sleep 3")
      lab.fail("curl -s --max-time 5 --http0.9 http://127.0.0.1:8888/ | grep SSH")
      vps.fail("runuser -u contexthole-send -- touch /var/lib/contexthole/x")
      vps.fail("runuser -u contexthole-send -- sh -c 'echo >> /var/lib/contexthole/events.jsonl'")
      vps.fail(f"runuser -u contexthole-send -- timeout 5 bash -c 'echo > /dev/tcp/{address}/9090'")
      vps.fail(f"runuser -u contexthole -- timeout 5 bash -c 'echo > /dev/tcp/{address}/9090'")
      # The server's log does not name the machine that copies.
      vps.fail(f"journalctl --no-pager | grep -v 'banner exchange' | grep -F {address}")

      # What is copied stays, and a link that breaks is not taken for a trap that stopped.
      lines = "wc -l < /var/lib/contexthole-copy/events.jsonl"
      before = int(lab.succeed(lines))
      vps.succeed("systemctl stop contexthole && rm /var/lib/contexthole/events.jsonl && systemctl start contexthole")
      lab.wait_until_succeeds("journalctl -u contexthole-panel | grep 'lost events'", timeout=30)
      assert int(lab.succeed(lines)) >= before
      vps.succeed("curl -sf http://127.0.0.1/.env")
      lab.wait_until_succeeds(f"test $({lines}) -gt {before}", timeout=30)
      vps.succeed("systemctl stop sshd.service; pkill sshd || true")
      lab.wait_until_succeeds(f"{state(lab)} | grep 'does not answer'", timeout=150)
      # The page works it out when it is asked, and the alert follows within a second or so.
      lab.wait_until_succeeds("journalctl -u contexthole-panel | grep 'may still be running'", timeout=30)
      lab.fail("journalctl -u contexthole-panel | grep 'The trap has stopped'")
    '';
}
