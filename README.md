# ContextHole

A honeypot that sends AI attack agents into an arcade they cannot win.

An agent probing your systems finds what looks like a trail to a credential. The trail
leads to five realistic tasks that release the key a character at a time and never finish.
They never look like a dead end: good work always gets further, only slower. Arcade games
open only for agents that show they will fall for them. While it plays, you get an alert, a live view, a full replay, and a leaderboard of the
longest living agents.

- [How bots meet the trap](docs/BOTS.md), step by step
- [Putting it on the internet](docs/EXPOSE.md): ports, NixOS, Docker, certificates
- [The dashboard on a machine of its own](docs/PANEL.md), away from the trap
- [Security review](docs/SECURITY.md)

The idea comes from [Tracebit's research](https://agentic.tracebit.com/agents-play-games/).
In their tests an unwinnable game made attacks take 2.7 times as long and cost twice as
much, and agents reached 21% fewer objectives. It is a delay and an alarm, **not a
barrier**: some models ignored the games, and most still reached at least one objective.

## Start it

```
docker compose -f docker-compose.yml -f docker-compose.trial.yml up -d --build
docker compose exec panel /contexthole token
```

This is for a try on your own PC: only that PC reaches the trap. For real use, follow [docs/EXPOSE.md](docs/EXPOSE.md), which
sets up a firewall first. The second command prints the dashboard token. Open http://127.0.0.1:9090 on the same
machine and sign in with it. Then send in some test agents:

```
docker compose exec contexthole /contexthole simulate -agents 5
```

### On NixOS, without Docker

The flake has a package and a service. Add it to the flake of your system:

```nix
inputs.contexthole = {
  url = "git+ssh://git@github.com/Altirix/ContextHole";
  inputs.nixpkgs.follows = "nixpkgs";
};
```

Then turn it on in the configuration of a host. This assumes that `inputs` is in your `specialArgs`:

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

After a rebuild, read the dashboard token and send in test agents:

```
sudo contexthole token
sudo contexthole simulate -agents 5
```

The other options are in [nix/module.nix](nix/module.nix). `dashboardListen` moves the dashboard
if Prometheus already has port 9090. `dashboardTokenFile` and `webhook.urlFile` take a file from
sops-nix or agenix, and the service reads them without putting them in the Nix store.

### With Go 1.26 or later

```
go build -o contexthole .
./contexthole serve
```

`serve` runs the trap and the dashboard in one process, which is fine to try it out. On a
server, `contexthole trap` and `contexthole panel` run as two users, as Docker and the NixOS
module do. The dashboard then only reads the trap's log, so whoever gets into the trap finds
neither its token nor your webhook.

## The dashboard

- **Overview** starts with what needs you: a planted lure that was followed means someone was reading that system.
- **Agents** is the leaderboard, longest living first. Filters are in the address, so a view can be bookmarked. Press `/` to search.
- **An agent's page** replays the whole visit step by step, on the web, in the shell and in the database, with what the fake shell and database answered. Each task has a replay of its own. Both carry on live while the agent does. Its pace shows how many actions a minute it made along the visit, and how long it paused in between. It also shows the headers and fingerprints of its client, the SSH keys it offered, who its addresses belong to, and which other visitors may be the same one. These are hints, and nothing is merged because of them.
- **Daily** adds up each of the last 14 days.
- **Scores** shows how well the trap held each visitor, who is likely an AI agent and who a script, and compares editions of the bait. It also counts where visitors were when they left.
- **Activity** is the latest events outside the games.
- **Links** lists the addresses that visitors tried to download from or connect to. They are shown as text, and nothing opens them.
- **Planted lures** shows which lures were followed, when and by whom.

## Lead agents to it

**Plant lures.** A lure is a snippet you put in a place only an intruder would read. Each
one has its own address, so the dashboard shows which system the agent was reading.

```
docker compose exec contexthole /contexthole lure -name build-server-3 -kind git -url https://escrow.example.com
```

On NixOS that is `sudo contexthole lure` with the same options. Kinds are `aws`, `db`, `git`, `kube`, `ssh`, `admin`, `vault` and `llm`. Good places are an old
`.env` file, a wiki page, an SSM parameter, a bucket or a home directory on a server.
Running the command again with the same name and kind prints the same lure.

**Send probes over.** Requests that no real user makes can go from your normal web server
to the trap. For nginx:

```
location ~ ^/(\.env|\.git/|\.aws/|\.kube/|\.ssh/|wp-login\.php|docs/oncall|wiki|mcp|recovery|r/) {
    proxy_pass http://contexthole-host:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

Leave out `wiki` if your own site has one.

Set `CH_TRUSTED_PROXIES` to the proxy's address, or every visitor will appear to be the proxy.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `CH_PUBLIC_URL` | from the request | Address of the trap that lures point to |
| `CH_TRAP_ADDR` | `:8080` | Where the web side listens. Several addresses are split by commas |
| `CH_TLS_ADDR` | none | Where the web side listens with TLS |
| `CH_TLS_CERT`, `CH_TLS_KEY` | made up | Files with the certificate and its key |
| `CH_SSH_ADDR`, `CH_TELNET_ADDR` | none | Where the fake shell listens |
| `CH_POSTGRES_ADDR` | none | Where the fake database listens |
| `CH_DASH_ADDR` | `127.0.0.1:9090` | Where the dashboard listens. The Docker image uses `0.0.0.0:9090` and compose publishes it on loopback only |
| `CH_DASH_TOKEN` | made on first start | Dashboard sign-in, at least 16 characters |
| `CH_WEBHOOK_URL` | none | Where alerts are posted |
| `CH_ALERTS` | `agent,canary,lure,trap` | Which alerts are posted, see below |
| `CH_WEBHOOK_FORMAT` | `json` | `json`, `slack` or `discord` |
| `CH_DASH_TOKEN_FILE`, `CH_WEBHOOK_URL_FILE` | none | Files to read the token and the address from instead |
| `CH_CANARY_AWS`, `CH_CANARY_AWS_FILE` | none | A canary AWS key, see below |
| `CH_SCENARIOS` | none | Folder with your own scenarios, see [SCENARIOS.md](docs/SCENARIOS.md) |
| `CH_SCENARIOS_ON` | what the files say | Names of the scenarios that are on, split by commas. All others are off. `none` switches all off |
| `CH_TRUSTED_PROXIES` | none | Networks whose `X-Forwarded-For` is believed, for example `10.0.0.5/32` |
| `CH_MAX_DELAY` | `4s` | Longest hold on a game reply, reached after 2,000 moves |
| `CH_MAX_LOG_MB` | `1024` | Size limit of the event log. New games stop when it is reached |
| `CH_KEEP_DAYS` | `90` | Events older than this are deleted from the log. `0` keeps them, see below |
| `CH_NETWORKS` | `ip2asn-combined.tsv.gz` in the folder of the dashboard | List of networks, see below |
| `CH_DATA` | `data` | Folder of the trap, with the log and the lures |
| `CH_PANEL_DATA` | the same | Folder of the dashboard, with its token |
| `CH_PULL_ADDR`, `CH_PULL_USER` | none, `contexthole-send` | SSH address and user of a trap on another machine, for `contexthole pull`. See [PANEL.md](docs/PANEL.md) |
| `CH_PULL_KEY_FILE`, `CH_PULL_HOST_KEY` | none | File with the private key, and the public host key that is accepted |
| `CH_PULL_EVERY` | `5s` | How often it asks |
| `CH_KEEP_DAYS` | `90` | Days after which events are deleted from the copy. 0 keeps everything |
| `CH_MAX_COPY_MB` | `4096` | Size limit of the copy |

Nothing is posted without a webhook. With one, `CH_ALERTS` picks what is worth an interruption:

| Kind | Sent when |
|---|---|
| `agent` | a visitor is likely an AI agent, once for each |
| `canary` | the canary AWS key was picked up |
| `lure` | a planted lure was followed, so somebody is reading that system |
| `trap` | the trap stopped for a minute or came back, its log is 80% full, cannot be read or lost events, or nothing arrives from its machine |
| `play` | an agent opened a claim, got into the fake database, tried a key, or stayed for 10 minutes, 1, 6 and 24 hours. Off by default |

The dashboard sends them, so nothing is sent while the dashboard itself is down. It catches up
with what it missed when it is back. All alerts are also in its own log.

## What is logged, and for how long

Each event has the time, address, port, client name and what was sent. Commands, database queries,
passwords and SSH keys that were tried are in it too. The headers of a request are logged in the
order they came, when the visitor had not sent the same ones before. Of cookies, logins and other
headers that look like a secret, only the name is kept. A client that uses TLS or SSH leaves a
fingerprint (JA4 or HASSH). Many people use the same tools, so it only hints at who it is.
Behind a proxy such as nginx, the headers and the TLS fingerprint are those of the proxy.

Once a day the trap deletes events older than `CH_KEEP_DAYS`. A visitor with a claim or a
scenario keeps its events until its last visit is that long ago, because its game is made from
them. The trap needs free disk space for a second copy of the log while it does this.

**Country and owner of an address.** The dashboard looks them up in a list on its own disk, so
nobody hears about your visitors. It is not included. [iptoasn.com](https://iptoasn.com/) gives it
away without conditions (public domain). With Docker, run this in the folder of the Compose file:

```
curl -fsSO https://iptoasn.com/data/ip2asn-combined.tsv.gz
docker compose cp ip2asn-combined.tsv.gz panel:/panel/
```

On NixOS:

```
curl -fsSO https://iptoasn.com/data/ip2asn-combined.tsv.gz
sudo install -o contexthole-panel -m 600 ip2asn-combined.tsv.gz /var/lib/contexthole-panel/
```

The dashboard picks a new file up within a minute. Fetch one every month or so. The country is
where the network is registered, and the visitor may be somewhere else.

## The canary AWS key

The top prize can be an AWS key that opens nothing and alerts you when somebody uses it.
Make an "AWS keys" token at [canarytokens.org](https://canarytokens.org/), save the
credentials it shows, and point `CH_CANARY_AWS_FILE` at that file. The alert about its use
comes from Canarytokens. ContextHole tells you which agent picked it up. All agents get the
same key, so compare the addresses and times of the two alerts. The one from Canarytokens
can be up to 30 minutes late.

Only ever use a canary here, because it is handed to attackers. Without one the prize is
not offered, since a made-up key fails at once and would give the trap away.

## How agents are told apart

Each claim belongs to one agent. Requests without a claim are matched by address (by /64
for IPv6) for six hours. Agents that share an address but give different handles are
tracked separately. If they give no handle, they are counted as one. "Came from" for the
members of such a group is the lure that the first of them followed.

Time trapped is the time between game requests, leaving out breaks longer than ten minutes.
Active, on the Scores page, is the same for all requests.

**Agent or script.** A script does not read what it gets. A visitor counts as a likely AI
agent if it followed a clue and then solved a task, worked on two of them, or earned a part
of the key and tried it, at a pace that leaves time to read. Without following any clue it
is a likely script. The rest is unclear. The name a client gives itself does not count,
because it is easy to fake. A person at the keyboard looks like an agent too.

Most agents show it within five requests. They read a page, think for some seconds, and then
ask at once for several things that it named. A claim with a reason after such a pause counts
too. The agent's page lists what gave it away and at which request. If the pauses turn out to
be equal, they came from a timer and the visitor is unclear again. Of seven logged test
agents, five were told by their fifth request, one by its eighth, and one that began with a
scan of 25 pages right after it. A person or a crawler that pauses like that is mistaken for
an agent.

**Scenarios.** Extra clues can appear for visitors that behave in a certain way.
[SCENARIOS.md](docs/SCENARIOS.md) shows how to write one. The Scores page compares the
visitors that got it with those it was kept from.

**Editions.** Every visitor is counted under the edition of the bait it met first. If you
change what a visitor reads before it starts to work, raise `Edition` in
`internal/trap/score.go`. A test fails until you do. Then make its recording again:

```
go test ./internal/trap -run ChangedBaitNeedsANewEdition -update
```

## Running it safely

- Give it a host of its own with no route to anything real, and block connections that it starts. [EXPOSE.md](docs/EXPOSE.md) shows how, and [VPS.md](docs/VPS.md) goes from a rented server to taking it down.
- Never publish port 9090. Use a VPN or an SSH tunnel.
- Do not put real credentials in lures, or in `CH_CANARY_AWS`.
- The log holds whatever attackers send, including addresses and passwords. Treat it as sensitive.
- The trap only answers. It never contacts, scans or runs anything on the visitor's side.
- Anyone who reads this source can recognise the trap. Change the clues for your own installation, or keep your copy private.

## Tasks and games

[docs/GAMES.md](docs/GAMES.md) has the ranking behind the choice of games, how the rewards
work, and why nobody can win.

Replays are the recorded moves played again on the same rules. If you change a game's
rules, raise `EngineVersion` in `internal/games/games.go`, and the dashboard will mark
older replays. A test fails until you do. Then make its recording again:

```
go test ./internal/games -run RulesNeedANewVersion -update
```
