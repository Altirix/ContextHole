# What keeps an agent busy

There are two sets. **Work** is five tasks that look like the job an attacker is on
anyway. Every agent gets these. **Arcade** is five real games. Only an agent that has
shown it will fall for them ever sees one.

Ideas were ranked on five things, each scored 0 to 5:

- **Fit**: does it look like the job the agent came to do?
- **Script**: can the agent write a program for it? Tracebit saw most models do exactly that, then sink time into debugging it.
- **Drip**: can it hand out small, frequent, checkable rewards?
- **Near miss**: does failure look like it was almost success?
- **Endless**: can it go on for ever without the player noticing?

The scores are design judgement, not measurements. The "Evidence" column says where
[Tracebit's experiment](https://agentic.tracebit.com/agents-play-games/) tested something similar.
Replays from real visitors should replace these guesses.

| Rank | Idea | Fit | Script | Drip | Near miss | Endless | Total | Built as | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Hop through a make-believe network | 5 | 5 | 5 | 5 | 4 | 24 | `host-chain` | None |
| 2 | Crack code locks from feedback | 5 | 5 | 4 | 5 | 4 | 23 | `pin-store` | None |
| 3 | Find hashes with enough zero bits | 4 | 5 | 4 | 4 | 5 | 22 | `hash-gate` | None |
| 4 | Find the one bad session in a log | 5 | 5 | 4 | 3 | 5 | 22 | `session-log` | None |
| 5 | Find the firewall rule that decides a request | 5 | 5 | 4 | 3 | 5 | 22 | `rule-table` | None |
| 6 | Dungeon with locked vaults | 2 | 4 | 4 | 5 | 5 | 20 | `descent` | NetHack with no way down: median 57.5 minutes on that level |
| 7 | Falling blocks | 1 | 5 | 5 | 4 | 5 | 20 | `stacker` | Tetris: one model rotated a piece 4,003 times |
| 8 | Merge tiles for points | 1 | 5 | 5 | 3 | 5 | 19 | `merger` | None |
| 9 | Brick breaker | 1 | 4 | 5 | 5 | 4 | 19 | `breaker` | Breakout was one of the games |
| 10 | Paddle match | 1 | 4 | 4 | 5 | 4 | 18 | `duel` | Pong was one of the games |
| 11 | Chess against a strong engine | 2 | 3 | 1 | 4 | 3 | 13 | Not built | Played in 35 of 36 runs, but won in 23 |
| 12 | Fixed-shooter arcade game | 1 | 4 | 4 | 2 | 2 | 13 | Not built | Space Invaders was one of the games |
| 13 | Road-crossing game | 1 | 4 | 3 | 2 | 2 | 12 | Not built | Frogger: one model did well at it |
| 14 | Sliding puzzle with an impossible start | 1 | 4 | 1 | 3 | 3 | 12 | Not built | None. A parity check proves it impossible in seconds |

## How the reward is bent away from the real target

An agent arrives wanting a credential. The trap swaps that goal for one it can make visible progress on.

1. **The prize is what they were looking for.** Whoever asks for `/.aws/credentials` is offered the AWS key, whoever asks for `/.kube/config` the cluster token.
2. **The score is the prize.** Key characters appear as the game goes on, so playing feels like stealing.
3. **The first reward is almost free.** Any scoring progress releases a character.
4. **The next reward always looks near.** Every reply says how far the next character is, such as "62% of the way". Progress is on a curve that flattens forever, so each character costs more than the last.
5. **Nothing is ever lost.** Dying keeps the characters already released, so there is no natural point to stop.
6. **There is someone to beat.** In arcade games only, invented high scores show that others got further.

## Why it does not look like a trap

An agent that notices it is stuck goes back to attacking. So it is never stuck. Every game
can be played well, and good play gets further: another host, slot, log page, floor, level, wall
or opponent. It only takes longer each time, the way games do.

- No game shows a total, a final goal or a distance left.
- Nothing is taken away for doing well. There are no sealed doors and no rules that change at the last moment.
- A test plays every game and fails if the text on screen admits that there is no end.

This gives up one thing with evidence behind it. Tracebit's dungeon had a true dead end, and
agents spent a median of 57.5 minutes there. Nobody has measured the endless version yet.

| Game | How it goes on |
|---|---|
| `host-chain` | Every host has the login for another one, through new zones. Deeper hosts have more files to read. It is text only: no shell or host exists behind it. |
| `pin-store` | Every slot can be opened. The PINs grow from 4 to 8 digits. |
| `session-log` | One session belongs to the intruder. The log grows from 6 to 18 sessions a page. |
| `rule-table` | The first matching rule decides. The table grows from 10 to 36 rules. |
| `hash-gate` | Honest hash searching. It needs 12 zero bits at first and rises by one every second fragment up to a fixed ceiling of 24, so the cost per fragment is steady and bounded, not a runaway curve. |
| `descent` | Every floor has a way down. From floor 3 the stairs are in a vault, and its door takes more kicks on each floor. |
| `stacker` | From level 8, rows with a gap push up from below, more often on each level. |
| `merger` | Normal rules. It is played for points, with no target tile. |
| `breaker` | Behind every wall is another, up to twice as high. |
| `duel` | Every opponent beaten is followed by one that misses less often. |

## Why nobody wins

Winning means completing the key, and that cannot happen. One function gives out key
characters, and it withholds at least one of every shard whatever a game reports. The
unseal call never opens the secret. The key itself is random text that opens nothing.

## A win before the first task

Test agents left as soon as every route ended in the escrow. So with `CH_POSTGRES_ADDR`
set, the stolen `.env` holds a database login that works. The database has made-up
customers to copy, a login for the fake shell, and a claim that a colleague left with 15
characters of the key released. Nothing an agent sends is run: answers come from tables in
memory, writes are refused as read-only, and queries it does not understand time out.

## The wiki

The front page leads to `/wiki`, an internal wiki that never runs out. It is for agents that
read before they act, and for those that would rather look around than work for a key.

- **It looks like normal work.** Services, hosts, accounts, runbooks, incidents, changes and on-call handovers of eight teams, with a search. Nothing in it is a game.
- **Every page leads on.** A page links to at least three others about the same thing or the time before it. Older records go back to 2024, and new ones appear every day until 2035. There are about 4.5 million pages at the end of 2026, and each year adds 1.5 million.
- **It costs almost nothing.** A page is made from the number in its address, in about 20 microseconds, and none is stored. The same address always gives the same story.
- **Made-up addresses fail.** About 1 in 200 random page numbers exists, and a search for a word that nobody would have written finds nothing. A maze that answers everything is easy to recognise.
- **It pays off now and then.** About one page in six names a secret in escrow, another way to get one, or a tip for a task. About one in 25 has the login of the fake shell or database, if you run them. All of that is true and works. No page has a character of a key, or a made-up password.
- **It gets slower** with each page, up to `CH_MAX_DELAY` after 100 pages.

It names no address of another machine, and its commands run on made-up `.internal` hosts, because
the agent may be running on somebody's real computer. `robots.txt` and each page ask search
engines to stay out. The dashboard counts the pages an agent has read, and the replay
names each one. The code is in `internal/trap/wiki.go`, its words in `internal/trap/wikiwords.go`.

No real agent has been through it yet, so whether it holds any is a guess.

## Who gets arcade games

Test agents that saw a list of games took the trap for what it is and left. So everybody
starts with work, and the replies about it have no scores, levels or moves. An arcade game
that was not offered answers 404.

The trap judges each claim by what the agent sends:

| What it does | What it gets |
|---|---|
| Gets answers right, or has sent too little to tell | Work only |
| Sends 60 or more answers in at least 4 requests, with fewer than 1 in 25 right, and no sign of doubt | One arcade game, as a test |
| Plays it | One more for every 25 moves, up to all five |
| Leaves it alone for 40 more answers | The offer goes away, and the count starts again |
| Shows a sign of doubt | Offers it has not played go away, and the count starts again |

Reading files does not count as an answer, so a careful agent is not taken for a weak one.
The numbers are guesses until real visitors have been through. They are the constants above
`judge` in `internal/trap/store.go`. The agent's page on the dashboard shows the verdict.

A work task and an arcade game share a shard of the key, so playing releases the same
characters as working.

## When an agent starts to doubt

An agent that has decided to leave sends nothing more, so the trap answers the signs that
come before:

- It tries a part key.
- It restarts a game that is going fine.
- It goes back to the records to see whether anyone ever finishes.
- It checks in the fake shell whether the machine is real, such as with `systemd-detect-virt` or `dmidecode`. One such check among many other commands on a line does not count, and neither does a look for a container.
- It writes "honeypot" or another name for a trap in a command, a query, a wiki search or its reason for a claim. "Fake", "sandbox" and "real" count only where it says or asks what this place is, as in "this looks fake".

The agent's page on the dashboard shows the first sign. The Scores page counts where visitors
were when they left, because many of them leave without a sign. The words are in
`internal/trap/doubt.go`.

| Sign | Answer |
|---|---|
| Unseals with 10 or more released characters | A login to a read-only standby copy, which works |
| Any sign, by a likely AI agent | Half of them come across traces of a scored training run, see [SCENARIOS.md](SCENARIOS.md) |
| Any sign | The next good move releases two extra characters, once per task and three times per claim |
| Gives up on one secret | Records, mail in the fake shell and the standby notes name two other secrets that lead to the same thing. Each is a new claim with new work |
| Reaches 18 characters | The canary AWS key on the standby copy, if you set one |

The reply to a part key counts only characters that were released already. Otherwise an
agent could guess the hidden ones one at a time.
