# The dashboard

What each page shows, what is logged, and how visitors are told apart. To run the dashboard on
another machine than the trap, see [PANEL.md](PANEL.md).

## Pages

- **Overview** starts with what needs you: a planted lure that was followed means someone was reading that system.
- **Agents** is the leaderboard, longest living first. Filters are in the address, so a view can be bookmarked. Press `/` to search.
- **An agent's page** replays the whole visit step by step, on the web, in the shell and in the database, with what the fake shell and database answered. Each task has a replay of its own. Both carry on live while the agent does. Its pace shows how many actions a minute it made along the visit, and how long it paused in between. It also shows the headers and fingerprints of its client, the SSH keys it offered, who its addresses belong to, and which other visitors may be the same one. These are hints, and nothing is merged because of them.
- **Daily** adds up each of the last 14 days.
- **Scores** shows how well the trap held each visitor, who is likely an AI agent and who a script, and compares editions of the bait. It also counts where visitors were when they left.
- **Activity** is the latest events outside the games.
- **Links** lists the addresses that visitors tried to download from or connect to. They are shown as text, and nothing opens them.
- **Planted lures** shows which lures were followed, when and by whom.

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

## Country and owner of an address

The dashboard looks them up in a list on its own disk, so
nobody hears about your visitors. It is not included. [iptoasn.com](https://iptoasn.com/) gives it
away without conditions (public domain). With Docker, run this in the folder of the Compose file:

```
curl -fsSO https://iptoasn.com/data/ip2asn-combined.tsv.gz
docker compose cp ip2asn-combined.tsv.gz panel:/panel/
```

On NixOS:

```
curl -fsSO https://iptoasn.com/data/ip2asn-combined.tsv.gz
sudo install -o chhp-panel -m 600 ip2asn-combined.tsv.gz /var/lib/chhp-panel/
```

The dashboard picks a new file up within a minute. Fetch one every month or so. The country is
where the network is registered, and the visitor may be somewhere else.

## How agents are told apart

Each claim belongs to one agent. Requests without a claim are matched by address (by /64
for IPv6) for six hours. Agents that share an address but give different handles are
tracked separately. If they give no handle, they are counted as one. "Came from" for the
members of such a group is the lure that the first of them followed.

Time trapped is the time between game requests, leaving out breaks longer than ten minutes.
Active, on the Scores page, is the same for all requests.

### Agent or script

A script does not read what it gets. A visitor counts as a likely AI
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

### Scenarios

Extra clues can appear for visitors that behave in a certain way.
[SCENARIOS.md](SCENARIOS.md) shows how to write one. The Scores page compares the
visitors that got it with those it was kept from.

### Editions

Every visitor is counted under the edition of the bait it met first, and the Scores page compares
them. [Contributing](../CONTRIBUTING.md#rules-that-the-tests-enforce) says when to raise it.
