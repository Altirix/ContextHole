# Settings

All settings are environment variables. The NixOS module sets them for you from its own options,
which are in [nix/module.nix](../nix/module.nix).

| Variable | Default | Meaning |
|---|---|---|
| `CH_PUBLIC_URL` | from the request | Address of the trap that lures point to |
| `CH_TRAP_ADDR` | `:8080` | Where the web side listens. Several addresses are split by commas. `none` is for a trap without one |
| `CH_TLS_ADDR` | none | Where the web side listens with TLS |
| `CH_TLS_CERT`, `CH_TLS_KEY` | made up | Files with the certificate and its key. With Docker these are paths in the container, so mount them |
| `CH_SSH_ADDR`, `CH_TELNET_ADDR` | none | Where the fake shell listens |
| `CH_POSTGRES_ADDR` | none | Where the fake database listens |
| `CH_DASH_ADDR` | `127.0.0.1:9090` | Where the dashboard listens. The Docker image uses `0.0.0.0:9090` and compose publishes it on loopback only |
| `CH_DASH_TOKEN` | made on first start | Dashboard sign-in, at least 16 characters |
| `CH_WEBHOOK_URL` | none | Where alerts are posted |
| `CH_ALERTS` | `agent,canary,lure,trap` | Which alerts are posted, see below. `none` posts nothing |
| `CH_WEBHOOK_FORMAT` | `json` | `json`, `slack` or `discord` |
| `CH_DASH_TOKEN_FILE`, `CH_WEBHOOK_URL_FILE` | none | Files to read the token and the address from instead. With Docker, paths on the host to files that user 65533 can read |
| `CH_CANARY_AWS`, `CH_CANARY_AWS_FILE` | none | A canary AWS key, see [LURES.md](LURES.md#the-canary-aws-key) |
| `CH_SCENARIOS` | none | Folder with your own scenarios, see [SCENARIOS.md](SCENARIOS.md) |
| `CH_SCENARIOS_ON` | what the files say | Names of the scenarios that are on, split by commas. All others are off. `none` switches all off |
| `CH_TRUSTED_PROXIES` | none | Networks whose `X-Forwarded-For` is believed, for example `10.0.0.5/32` |
| `CH_MAX_DELAY` | `4s` | Longest hold on a game reply, reached after 2,000 moves |
| `CH_MAX_LOG_MB` | `1024` | Size limit of the event log. New games stop when it is reached |
| `CH_KEEP_DAYS` | `90` | Events older than this are deleted from the log, and from the copy on a dashboard of its own. `0` keeps them, see [DASHBOARD.md](DASHBOARD.md#what-is-logged-and-for-how-long) |
| `CH_NETWORKS` | `ip2asn-combined.tsv.gz` in the folder of the dashboard | List of networks, see [DASHBOARD.md](DASHBOARD.md#country-and-owner-of-an-address) |
| `CH_DATA` | `data` | Folder of the trap, with the log and the lures |
| `CH_PANEL_DATA` | the same | Folder of the dashboard, with its token |
| `CH_PULL_ADDR`, `CH_PULL_USER` | none, `chhp-send` | SSH address and user of a trap on another machine, for `chhp pull`. See [PANEL.md](PANEL.md) |
| `CH_PULL_KEY_FILE`, `CH_PULL_HOST_KEY` | none | File with the private key, and the public host key that is accepted |
| `CH_PULL_EVERY` | `5s` | How often it asks |
| `CH_MAX_COPY_MB` | `4096` | Size limit of the copy |

## Alerts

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

## Commands

| Command | What it does |
|---|---|
| `chhp trap` | Runs the trap |
| `chhp panel` | Runs the dashboard and sends the alerts |
| `chhp serve` | Runs both in one process, to try it out |
| `chhp token` | Prints the dashboard token |
| `chhp lure` | Makes a lure to plant, see [LURES.md](LURES.md) |
| `chhp simulate` | Sends test agents to your own trap |
| `chhp scenarios` | Checks scenario files, see [SCENARIOS.md](SCENARIOS.md) |
| `chhp score` | Compares logged runs, see [bench/README.md](../bench/README.md) |
| `chhp health` | Tells whether the trap is alive, or the dashboard with `chhp health panel` |
| `chhp pull`, `chhp send` | Copy the log to a dashboard on another machine, see [PANEL.md](PANEL.md) |
