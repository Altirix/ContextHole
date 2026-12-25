# ContextHole

[![Tests](https://github.com/Altirix/ContextHole/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/Altirix/ContextHole/actions/workflows/test.yml?query=branch%3Amain)
[![Release](https://img.shields.io/github/v/release/Altirix/ContextHole?sort=semver)](https://github.com/Altirix/ContextHole/releases)
[![Go](https://img.shields.io/github/go-mod/go-version/Altirix/ContextHole)](go.mod)
[![NixOS module](https://img.shields.io/badge/NixOS-module-5277C3?logo=nixos&logoColor=white)](nix/module.nix)
[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-blue)](LICENSE)

A honeypot that keeps AI attack agents busy with work they can never finish. Source-available under PolyForm Noncommercial 1.0.0, self-hosted.

<p align="center">
  <img src="docs/screenshots/phone-overview.webp" width="190" alt="The overview: how deep each agent is in the hole, and how much time it has lost">
  <img src="docs/screenshots/phone-agents.webp" width="190" alt="The leaderboard of the longest living agents">
  <img src="docs/screenshots/phone-replay.webp" width="190" alt="A replay of an agent that hops through a made-up network">
  <img src="docs/screenshots/phone-lures.webp" width="190" alt="The planted lures, and which of them were followed">
</p>

An agent that probes your systems finds what looks like a trail to a credential. The trail leads to realistic tasks that release the key a character at a time and never finish. Good work always gets further, only slower. Meanwhile you get an alert, a live view and a full replay.

It is a delay and an alarm, **not a barrier**. The idea comes from [Tracebit's research](https://agentic.tracebit.com/agents-play-games/). In their tests an unwinnable game made attacks take 2.7 times as long and cost twice as much, and agents reached 21% fewer objectives. Some models ignored the games, and most still reached at least one objective.

The pictures show scripted test visitors, not real attackers.

## Features

### The trap

- **Bait that fits the visitor.** Whoever asks for `/.aws/credentials` is offered an AWS key, whoever asks for `/.kube/config` a cluster token. The files look real, with the secret missing and a note of where it went.
- **More than a web page.** A fake shell over SSH and Telnet, a fake PostgreSQL database, an MCP server with secrets to read, and an internal wiki that never runs out.
- **Five endless tasks.** Hop through a made-up network, open code locks, find the intruder in a log, find the firewall rule that decides, and search for hashes. Every task can be done well, and there is always another one.
- **Five arcade games.** Only agents that show they will fall for them ever see one.
- **Nobody wins.** At least one character of every part of the key is held back, and the key opens nothing.

<p align="center">
  <img src="docs/screenshots/visit.webp" width="400" alt="An agent reads the notes that were left for it in the fake shell">
  <img src="docs/screenshots/task.webp" width="400" alt="An agent finds the login for the next host of a made-up network">
  <img src="docs/screenshots/log.webp" width="400" alt="An agent looks for the intruder in a log">
  <img src="docs/screenshots/blocks.webp" width="400" alt="A weaker agent plays falling blocks">
</p>

### Watching them

- **Overview.** Who is in the hole now, how deep, and what needs you.
- **Replays.** Watch a whole visit step by step, on the web, in the shell, in the database and in each task. It carries on live while the agent does.
- **Leaderboard.** The longest living agents come first, and many can be trapped at once.
- **Agent or script.** Each visitor is judged by how it thinks and pauses, not by the name it gives itself. Its page lists what gave it away.

<p align="center">
  <img src="docs/screenshots/overview.webp" width="760" alt="The overview on a wide screen">
</p>

<p align="center">
  <img src="docs/screenshots/agents.webp" width="400" alt="The leaderboard">
  <img src="docs/screenshots/pace.webp" width="400" alt="How fast an agent worked during its visit, and the facts about it">
</p>

### Lures and alerts

- **Planted lures.** Put a snippet in an old `.env` file, a wiki page or a home directory. If somebody follows it, you know which system they were reading.
- **Alerts.** Sent to a webhook, Slack or Discord when an agent arrives, a lure is followed, a canary is picked up, or the trap has a problem.
- **A canary AWS key.** The top prize can be a real key that opens nothing and tells you when it is used.

<p align="center">
  <img src="docs/screenshots/lures.webp" width="400" alt="The planted lures">
  <img src="docs/screenshots/activity.webp" width="400" alt="The latest events">
</p>

### Also

- **Scenarios.** Give certain visitors extra clues from a text file, with no code. The Scores page compares those who got them with those who did not.
- **Trap and dashboard are apart.** They run as two users, or on two machines. The dashboard only reads the log.
- **Nothing a visitor sends is run**, and the trap never contacts anybody.
- **Small.** One Go program with one dependency. The trap alone runs on a server with 1 GB of memory and one core.
- Phone and desktop layouts, light and dark.

<p align="center">
  <img src="docs/screenshots/scores.webp" width="400" alt="The scores, by edition of the bait and first impression">
  <img src="docs/screenshots/light.webp" width="400" alt="The overview in the light theme">
</p>

## Try it

This is for your own PC, and only that PC reaches the trap:

```
git clone https://github.com/Altirix/ContextHole
cd ContextHole
docker compose -f docker-compose.yml -f docker-compose.trial.yml up -d --build
docker compose exec panel /chhp token
```

The last command prints the dashboard token. Open http://127.0.0.1:9090 and sign in with it. Then send in some test agents:

```
docker compose exec contexthole /chhp simulate -agents 5
```

Without Docker, with Go 1.26 or later, `go build -o chhp .` and `./chhp serve` do the same.

## Run it

Read [Putting the trap on the internet](docs/EXPOSE.md) first. It sets up a firewall before anything is open.

- **Docker:** [A server of its own](docs/VPS.md) goes from a rented server to taking it down.
- **NixOS:** the flake has a package and a service. Add it to the flake of your system:

```nix
inputs.contexthole = {
  url = "github:Altirix/ContextHole";
  inputs.nixpkgs.follows = "nixpkgs";
};
```

Then turn it on for a host. This assumes that `inputs` is in your `specialArgs`:

```nix
{ inputs, ... }:
{
  imports = [ inputs.contexthole.nixosModules.default ];

  services.contexthole = {
    enable = true;
    openFirewall = true; # the trap on port 8080, never the dashboard
    publicUrl = "http://escrow.example.com:8080";
  };
}
```

After a rebuild, `sudo chhp token` prints the dashboard token and `sudo chhp simulate -agents 5` sends in test agents. `dashboardListen` moves the dashboard if port 9090 is taken. `dashboardTokenFile` and `webhook.urlFile` take a file from sops-nix or agenix, which stays out of the Nix store.

## Good to know

| Topic | What to expect |
|---|---|
| Where to run it | On a host of its own, with no route to anything real, and with connections that it starts blocked. |
| Dashboard | Never publish port 9090. Use a VPN or an SSH tunnel. |
| Credentials | Never put a real one in a lure or in `CH_CANARY_AWS`. |
| The log | It holds what attackers send, including addresses and passwords. Treat it as sensitive. Events are deleted after 90 days, except for visitors that keep coming back. |
| Suspicious agents | Some still see the trap. In [our own tests](bench/README.md) the careful ones left within 41 requests. |
| This source | Anyone who reads it can recognise the trap. Change the clues for your own installation. |

## Docs

| Document | Question it answers |
|---|---|
| [How bots meet the trap](docs/BOTS.md) | What does a bot do, and what does it get at each step? |
| [Putting it on the internet](docs/EXPOSE.md) | Which ports, firewall rules and certificates do I need? |
| [A server of its own](docs/VPS.md) | How do I run it on a rented server with Docker? |
| [Leading agents to it](docs/LURES.md) | How do I plant lures, forward probes and set up a canary key? |
| [The dashboard](docs/DASHBOARD.md) | What does each page show, what is logged, and how are agents told apart? |
| [The dashboard on another machine](docs/PANEL.md) | How do I keep the dashboard away from the trap? |
| [Settings](docs/SETTINGS.md) | Which settings, alerts and commands are there? |
| [Tasks and games](docs/GAMES.md) | Why these games, and why can nobody win? |
| [Scenarios](docs/SCENARIOS.md) | How do I write extra clues of my own? |
| [Security review](docs/SECURITY.md) | What was checked and fixed, and what is left? |
| [Contributing](CONTRIBUTING.md) | What does a change need before review? |

Report a security problem privately, as [SECURITY.md](SECURITY.md) says.

## License

ContextHole is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). You may use, change and share it for any noncommercial purpose; commercial use needs separate permission from the author.

The dashboard includes the fonts Pragmasevka and Departure Mono, under the SIL Open Font License 1.1. Their licence texts are in [`internal/trap/web/fonts`](internal/trap/web/fonts).
