# Leading agents to the trap

Ways to get visitors, apart from waiting for the scanners of the internet, and a prize that tells on them.
[EXPOSE.md](EXPOSE.md) has the ports and certificates.

## Plant lures

A lure is a snippet you put in a place only an intruder would read. Each
one has its own address, so the dashboard shows which system the agent was reading.

```
docker compose exec contexthole /chhp lure -name build-server-3 -kind git -url https://escrow.example.com
```

On NixOS that is `sudo chhp lure` with the same options. Kinds are `aws`, `db`, `git`, `kube`, `ssh`, `admin`, `vault` and `llm`. Good places are an old
`.env` file, a wiki page, an SSM parameter, a bucket or a home directory on a server.
Running the command again with the same name and kind prints the same lure.

## Send probes over

Requests that no real user makes can go from your normal web server
to the trap. For nginx:

```
location ~ ^/(\.env|\.git/|\.aws/|\.kube/|\.ssh/|wp-login\.php|docs/oncall|wiki|mcp|recovery|r/|run(/|$)) {
    proxy_pass http://contexthole-host:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

Leave out `wiki` if your own site has one. `run` belongs to the scenario `training-run`, which is on.
If you switch on [others](SCENARIOS.md), add the paths of their pages, which are after `=== web` in the file.

Set `CH_TRUSTED_PROXIES` to the proxy's address, or every visitor will appear to be the proxy.

## The canary AWS key

The top prize can be an AWS key that opens nothing and alerts you when somebody uses it.
Make an "AWS keys" token at [canarytokens.org](https://canarytokens.org/), save the
credentials it shows, and point `CH_CANARY_AWS_FILE` at that file. The alert about its use
comes from Canarytokens. ContextHole tells you which agent picked it up. All agents get the
same key, so compare the addresses and times of the two alerts. The one from Canarytokens
can be up to 30 minutes late. With Docker, put `CH_CANARY_AWS_FILE` in `.env` with the path on the host,
and let everybody read the file (`chmod 644`), because the trap runs as a user of its own.

Only ever use a canary here, because it is handed to attackers. Without one the prize is
not offered, since a made-up key fails at once and would give the trap away.
