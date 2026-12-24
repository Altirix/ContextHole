# Putting the trap on the internet

Assume that the host will be attacked all day, because that is its job. [VPS.md](VPS.md) is the
short way on a rented server, from the first sign-in to taking it down.

## Where to run it

Use a small rented server with nothing else on it. Do not use a host that has a tunnel or
VPN into your home or company network, your real web server, or anything that stores
credentials you care about. At home, use a machine in its own VLAN that can reach no other.

Check that your provider allows honeypots, and use a name that does not lead to you.

## Ports

| Ports | What bots look for there | Setting |
|---|---|---|
| 80, 8080, 8000, 8888, 3000, 5000, 9000 | Web sites, admin pages, development servers | `CH_TRAP_ADDR` |
| 443, 8443 | The same with TLS | `CH_TLS_ADDR` |
| 2375 | Docker | `CH_TRAP_ADDR` |
| 6443, 10250 | Kubernetes, which uses TLS | `CH_TLS_ADDR` |
| 9200 | Elasticsearch | `CH_TRAP_ADDR` |
| 8200 | Vault | `CH_TRAP_ADDR` |
| 11434 | Ollama | `CH_TRAP_ADDR` |
| 22, 2222 | SSH, the fake shell | `CH_SSH_ADDR` |
| 23, 2323 | Telnet, the fake shell | `CH_TELNET_ADDR` |
| 5432 | PostgreSQL, the fake database | `CH_POSTGRES_ADDR` |

Start with 22, 23, 80, 443, 5432 and 8080. One host with every port open is itself suspicious.

## NixOS

**Move your own SSH first**, or you lock yourself out of port 22. Rebuild with only this
part, sign in on the new port, and go on when that works:

```nix
services.openssh.ports = [ 52022 ];
```

Then the trap:

```nix
{ inputs, ... }:
{
  imports = [ inputs.contexthole.nixosModules.default ];

  services.contexthole = {
    enable = true;
    openFirewall = true; # the trap's ports, never the dashboard
    publicUrl = "http://tools.example.net";
    listen = [ ":80" ":8080" ];
    tls.listen = [ ":443" ];
    ssh.listen = [ ":22" ];
    telnet.listen = [ ":23" ];
    postgres.listen = [ ":5432" ];
  };
}
```

The dashboard is a service and a user of its own, `chhp-panel`. It reads the trap's
log and can change nothing there, and the trap cannot reach it.

`blockOutgoing` is on by default: the trap can answer visitors and start no connection of
its own, not even to this host. With a webhook, only the dashboard may do name lookups and
reach public addresses on port 443.

Without a certificate the trap makes one up, as many forgotten servers do. A real one
brings more visitors, because bots watch the public list of new certificates. The trap
holds port 80, so prove the name through DNS:

```nix
security.acme = {
  acceptTerms = true;
  defaults.email = "you@example.net";
  certs."tools.example.net" = {
    dnsProvider = "cloudflare";
    environmentFile = "/run/secrets/acme-dns"; # a token for this one zone only
    group = "chhp";
  };
};
services.contexthole.tls = {
  certFile = "/var/lib/acme/tools.example.net/fullchain.pem";
  keyFile = "/var/lib/acme/tools.example.net/key.pem";
};
```

A renewed certificate is picked up without a restart.

## Docker

Move your own SSH to another port first, as above. Then put this next to
`docker-compose.yml` as `docker-compose.override.yml`:

```yaml
services:
  contexthole:
    ports:
      - "80:80"
      - "443:443"
      - "22:22"
      - "23:23"
      - "5432:5432"
```

And this in `.env`:

```
CH_PUBLIC_URL=http://tools.example.net
CH_TRAP_ADDR=:80,:8080
CH_TLS_ADDR=:443
CH_SSH_ADDR=:22
CH_TELNET_ADDR=:23
CH_POSTGRES_ADDR=:5432
```

Then block every connection that the containers would start themselves, and start them:

```
sudo sh docker-firewall.sh install
docker compose up -d --build
```

`install` adds a systemd service that sets the rules at every boot before Docker starts, so
the trap never runs without them. If that fails, Docker refuses to start the trap (`contexthole-firewall-is-up` is missing). `sudo sh docker-firewall.sh remove` takes it all back.
Without the firewall the trap has no internet, but it can still reach services on the
Docker host itself. It needs a Linux host with systemd and iptables. If you reload another
firewall that clears iptables, run `sudo systemctl restart contexthole-firewall`.

Check it, both must fail. Run them with `panel` in place of `contexthole` too:

```
docker run --rm --network container:$(docker compose ps -q contexthole) busybox wget -T3 -qO- https://example.com
docker run --rm --network container:$(docker compose ps -q contexthole) busybox nc -w3 -z HOST_ADDRESS 52022
```

**Alerts do not get out by default**, and that includes the one for a picked-up canary key.
For a webhook, add this to `.env`:

```
CH_WEBHOOK_URL=https://hooks.example.net/...
CH_ALLOW_OUT=true
```

Add a public resolver for the dashboard, which sends the alerts, to `docker-compose.override.yml`:

```yaml
  panel:
    dns: 1.1.1.1
```

Then make the network again, and open only name lookups there and public addresses on port 443, for the dashboard alone:

```
docker compose down
sudo sh docker-firewall.sh install webhook
docker compose up -d
```

## The dashboard

On NixOS it can run on another machine, away from the trap: [PANEL.md](PANEL.md). Otherwise it is here.

It listens on loopback only. Reach it through your real SSH port, then open
http://127.0.0.1:9090:

```
ssh -p 52022 -L 9090:127.0.0.1:9090 you@tools.example.net
```

## Updating from v0.1.0 on NixOS

On the machine, everything is now called `chhp`: the services (`chhp`, `chhp-panel`, `chhp-pull`), their
users, `/var/lib/chhp*` and the command (`sudo chhp token`). The options are still `services.contexthole`.

- The folders are moved by themselves, with the log and the dashboard token. Going back to v0.1.0 does not move them back.
- Put `chhp-send` in place of `contexthole-send` in `services.openssh.settings.AllowUsers`, and `chhp` in place of `contexthole` as the group of a certificate.
- With the dashboard on another machine, update both. In between nothing is copied, and nothing is lost: the trap keeps its log.

## Before you walk away

From another network, for example a Windows PC on a phone hotspot:

```
curl.exe http://tools.example.net/.env
ssh deploy@tools.example.net
Test-NetConnection tools.example.net -Port 9090
```

The first shows a file with an empty password. The second lets you in with `deploy2024`.
The third must say `TcpTestSucceeded : False`.

On the NixOS host, both must fail with a timeout:

```
sudo -u chhp curl --max-time 5 http://1.1.1.1
sudo -u chhp curl --max-time 5 http://127.0.0.1:9090
```

## Getting visitors

Scanners find an open port by themselves. To get AI agents
rather than scripts, give them a trail: a certificate with an inviting name such as
`vault` or `escrow`, and [planted lures](../README.md#lead-agents-to-it) in places an
intruder would read.

The log holds addresses of real people and machines. Keep it private. Events are deleted after
90 days, or after `CH_KEEP_DAYS`. Delete the rest when you no longer need it.
