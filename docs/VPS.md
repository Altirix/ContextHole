# A server of its own, from start to takedown

The whole way for a small rented server with Debian and Docker. [EXPOSE.md](EXPOSE.md) has
the reasons, the other ports and the NixOS way. With NixOS, the dashboard can also
run on a machine of yours instead of on this server, see [PANEL.md](PANEL.md).

## 1. Rent it

- 2 GB of memory, 20 GB of disk and 2 CPU cores are enough. One core works too, but then a busy trap slows the dashboard and your own SSH.
  - The trap and the dashboard may use 512 MB and one core each. The build runs on the server and takes about 300 MB on one core.
  - The event log stops at 1 GB (`CH_MAX_LOG_MB`), and Docker keeps at most 30 MB of what each container prints.
  - With NixOS the same size does if you build the system elsewhere and only send it over. To build it on the server, take about 4 GB of memory and 40 GB of disk. That is an estimate, nobody measured it.
  - One core and 1 GB are enough for the trap alone, with NixOS and the dashboard [on another machine](PANEL.md). It idles at about 13 MB. With 10,000 visitors and 20,000 claims in memory, as many as it keeps, it holds 135 MB and takes up to twice that. Open connections take about 40 KB each.
  - After a restart the trap first reads its whole log, and catches nothing until it is done. 700 MB took 14 seconds of a whole core. A server that guarantees only an eighth of one may need two minutes, and the dashboard then says that the trap has stopped. A smaller `CH_MAX_LOG_MB` shortens that.
- Take a public IPv4 address of its own. The trap needs the real ports, so an address shared with other customers (NAT) does not work. With Docker, all IPv6 visitors count as one.
- Check that the provider allows honeypots. Abuse mail about your address is normal.
- Use an account, SSH key and name that nothing else of yours uses. Never add the server to a VPN or tunnel, and keep no GitHub login on it.
- In the provider's firewall, allow incoming TCP on 22, 23, 80, 443, 5432, 8080 and 52022, and nothing else. This firewall is also your off switch.

## 2. Move your own SSH

The trap needs port 22. This also turns off passwords, so sign in with your SSH key first.
On the server, as root:

```
printf 'Port 52022\nPasswordAuthentication no\nAllowAgentForwarding no\n' > /etc/ssh/sshd_config.d/00-own.conf
sshd -t && systemctl restart ssh
```

Keep that session open, and go on only when a new one works from your PC:

```
ssh -p 52022 root@SERVER
```

On the server, turn on security updates and install Docker:

```
apt-get update && apt-get install -y unattended-upgrades curl iptables
curl -fsSL https://get.docker.com | sh
```

## 3. Copy the trap over

From your PC, so that the server never needs access to the repository. In PowerShell:

```
cmd /c "gh api repos/Altirix/ContextHole/tarball > contexthole.tar.gz"
scp -P 52022 contexthole.tar.gz root@SERVER:
```

On the server:

```
mkdir -p /opt/contexthole && tar -xzf contexthole.tar.gz -C /opt/contexthole --strip-components=1
cd /opt/contexthole
```

Add the `docker-compose.override.yml` and `.env` from [EXPOSE.md](EXPOSE.md#docker), with
your own name or address in `CH_PUBLIC_URL`.

## 4. Start it

```
sh docker-firewall.sh install
docker compose up -d --build
docker compose exec panel /contexthole token
```

The last line prints the dashboard token. Open the dashboard through SSH from your PC, then
go to http://127.0.0.1:9090:

```
ssh -p 52022 -L 9090:127.0.0.1:9090 root@SERVER
```

Do the checks in [EXPOSE.md](EXPOSE.md#before-you-walk-away). Then reboot once, and check that the
trap answers and that this fails:

```
docker run --rm --network container:$(docker compose ps -q contexthole) busybox wget -T3 -qO- https://example.com
```

## 5. Update it

Copy the new version over as in step 3, then:

```
cd /opt/contexthole
docker compose up -d --build
```

The log and the scores stay. If the bait changed, the Scores page shows the new edition on
a line of its own.

## 6. Take it down

**Off at once, log kept.** Either block everything except 52022 in the provider's firewall,
or on the server:

```
cd /opt/contexthole && docker compose down
```

`docker compose up -d` brings it back with its log.

**For good.** Save the log first, if you want it. On the server:

```
cd /opt/contexthole && docker compose down
docker run --rm -v contexthole_data:/data busybox tar -cz -C /data . > /root/contexthole-data.tar.gz
```

From your PC:

```
scp -P 52022 root@SERVER:contexthole-data.tar.gz .
```

Then delete the server and its snapshots at the provider, and its DNS record. Remove the
lures you planted elsewhere, because they would lead to whoever gets the address next.
Delete the webhook and the canary key where you made them.

**If you think somebody got out of the trap.** Do not sign in to look around. Block all
traffic in the provider's firewall, take a snapshot if you want to study it, and delete the
server. Replace the webhook, the canary key and the SSH key you used for it.
