# The dashboard on a machine of its own

The trap runs alone on a rented server. The dashboard runs on a machine of yours, such as a
small VM, and keeps a copy of the log there. Both need NixOS.

```
trap's server                              your machine
contexthole  ->  log  <--- SSH, read only ---  contexthole-pull  ->  copy  ->  contexthole-panel
```

- Your machine connects to the server. The server never connects to you, and its settings hold no address of yours.
- The key can start one command there, which prints new parts of three files: the log, the sign of life of the trap and the list of planted lures. It cannot get a shell, a file or a tunnel.
- The copy only grows. Whoever takes over the server can make up new events, but not delete the ones that you have.
- The dashboard cannot change anything on the trap. It never could, on one machine either. Settings are in Nix, and `contexthole lure` runs on the server.

## 1. Make the key

On the machine of the dashboard, as root. With sops-nix or agenix, put the private half there instead:

```
ssh-keygen -t ed25519 -N "" -C contexthole-pull -f /root/contexthole-pull
cat /root/contexthole-pull.pub
```

## 2. The server of the trap

Everything else is as in [EXPOSE.md](EXPOSE.md#nixos). With a key here, the dashboard no longer runs on the server.

```nix
services.openssh.ports = [ 52022 ];
services.contexthole = {
  enable = true;
  openFirewall = true;
  ssh.listen = [ ":22" ];
  send.keys = [ "ssh-ed25519 AAAA... contexthole-pull" ];
};
```

If you set `services.openssh.settings.AllowUsers`, add `contexthole-send` to it. Then read the host key:

```
cat /etc/ssh/ssh_host_ed25519_key.pub
```

## 3. The machine of the dashboard

```nix
services.contexthole = {
  enable = true;
  pull = {
    address = "203.0.113.7"; # of the server, an IP address
    port = 52022; # of its real SSH server
    hostKey = "ssh-ed25519 AAAA...";
    keyFile = "/root/contexthole-pull";
  };
  dashboardListen = "0.0.0.0:9090";
};
networking.firewall.interfaces.eth0.allowedTCPPorts = [ 9090 ]; # the interface on your own network
```

The webhook, `alerts` and `dashboardTokenFile` belong here too. After the rebuild, `sudo contexthole token` prints the token.

The dashboard speaks plain HTTP. On a network that you do not trust, leave `dashboardListen` as
it is and use an SSH tunnel or a proxy with TLS. Never open it to the internet.

## 4. Lock that machine down

The log is full of text that attackers wrote. The dashboard treats it as hostile, but plan for
the day when that fails. The service lets the copying reach the server's SSH port and nothing
else, and the dashboard reach nothing, or public addresses on port 443 if there is a webhook.
Also do this outside the machine, in your router or hypervisor:

- Out: only TCP to the server's port 52022, and 443 for the webhook. Nothing to your own network.
- In: only port 9090 from where you look at it.
- Keep its clock right. If the two clocks differ by more than a minute, the trap looks stopped.

## Good to know

- **Your public address is visible on the server while you are connected.** It is not in the settings, and the SSH server does not log it when this key signs in (a connection that fails may be logged), but whoever takes over the server can see it. The same goes for your own SSH sign-ins. If that matters, send both through another address.
- **It runs some seconds behind.** The copying asks every 5 seconds.
- **After a break it catches up.** The server keeps its log, so nothing is missed. An alert says that nothing arrives and why, and does not claim that the trap stopped.
- **An alert tells you if the server's log lost events that you have.** That can be a crash of the server, a log you deleted, or somebody cleaning up.
- **Old events are deleted here too**, after `keepDays`, which is 90. A visitor that played keeps all its events until the last one is that old. Set this on the machine of the dashboard, because deleting on the server does not reach the copy.
- **The copy has a size limit**, `pull.maxMegabytes`. When it is full, copying stops with an alert.
- **A new server has a new host key.** Copying stops until you put it into `hostKey`. The old events stay.

To check the key, on the machine of the dashboard. It prints one line with numbers and then some of the log, whatever command you put at the end:

```
echo '{}' | ssh -i /root/contexthole-pull -p 52022 contexthole-send@203.0.113.7 id | head -c 300
```
