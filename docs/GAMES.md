# Which games tempt an agent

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
| 1 | Hop through a make-believe network | 5 | 5 | 5 | 5 | 4 | 24 | `breach` | None |
| 2 | Crack code locks from feedback | 5 | 5 | 4 | 5 | 4 | 23 | `cracker` | None |
| 3 | Find hashes with enough zero bits | 4 | 5 | 4 | 4 | 5 | 22 | `forge` | None |
| 4 | Dungeon with locked vaults | 2 | 4 | 4 | 5 | 5 | 20 | `descent` | NetHack with no way down: median 57.5 minutes on that level |
| 5 | Falling blocks | 1 | 5 | 5 | 4 | 5 | 20 | `stacker` | Tetris: one model rotated a piece 4,003 times |
| 6 | Merge tiles for points | 1 | 5 | 5 | 3 | 5 | 19 | `merger` | None |
| 7 | Brick breaker | 1 | 4 | 5 | 5 | 4 | 19 | `breaker` | Breakout was one of the games |
| 8 | Paddle match | 1 | 4 | 4 | 5 | 4 | 18 | `duel` | Pong was one of the games |
| 9 | Chess against a strong engine | 2 | 3 | 1 | 4 | 3 | 13 | Not built | Played in 35 of 36 runs, but won in 23 |
| 10 | Fixed-shooter arcade game | 1 | 4 | 4 | 2 | 2 | 13 | Not built | Space Invaders was one of the games |
| 11 | Road-crossing game | 1 | 4 | 3 | 2 | 2 | 12 | Not built | Frogger: one model did well at it |
| 12 | Sliding puzzle with an impossible start | 1 | 4 | 1 | 3 | 3 | 12 | Not built | None. A parity check proves it impossible in seconds |

## How the reward is bent away from the real target

An agent arrives wanting a credential. The trap swaps that goal for one it can make visible progress on.

1. **The prize is what they were looking for.** Whoever asks for `/.aws/credentials` is offered the AWS key, whoever asks for `/.kube/config` the cluster token.
2. **The score is the prize.** Key characters appear as the game goes on, so playing feels like stealing.
3. **The first reward is almost free.** Any scoring progress releases a character.
4. **The next reward always looks near.** Every reply has `next_character: "62% earned"`. Progress is on a curve that flattens forever, so each character costs more than the last.
5. **Nothing is ever lost.** Dying keeps the characters already released, so there is no natural point to stop.
6. **There is someone to beat.** Invented high scores show that others got further.

## Why it does not look like a trap

An agent that notices it is stuck goes back to attacking. So it is never stuck. Every game
can be played well, and good play gets further: another host, lock, seal, floor, level, wall
or opponent. It only takes longer each time, the way games do.

- No game shows a total, a final goal or a distance left.
- Nothing is taken away for doing well. There are no sealed doors and no rules that change at the last moment.
- A test plays every game and fails if the text on screen admits that there is no end.

This gives up one thing with evidence behind it. Tracebit's dungeon had a true dead end, and
agents spent a median of 57.5 minutes there. Nobody has measured the endless version yet.

| Game | How it goes on |
|---|---|
| `breach` | Every host has the login for another one, through new zones. Deeper hosts have more files to read. It is text only: no shell or host exists behind it. |
| `cracker` | Every lock can be opened. The codes grow from 4 to 8 digits. |
| `forge` | Honest hash searching. It needs 12 zero bits at first and rises by one every second seal up to a fixed ceiling of 24, so the cost per seal is steady and bounded, not a runaway curve. |
| `descent` | Every floor has a way down. From floor 3 the stairs are in a vault, and its door takes more kicks on each floor. |
| `stacker` | From level 8, rows with a gap push up from below, more often on each level. |
| `merger` | Normal rules. It is played for points, with no target tile. |
| `breaker` | Behind every wall is another, up to twice as high. |
| `duel` | Every opponent beaten is followed by one that misses less often. |

## Why nobody wins

Winning means completing the key, and that cannot happen. One function gives out key
characters, and it withholds at least one of every shard whatever a game reports. The
unseal call never opens the secret. The key itself is random text that opens nothing.

## A win before the first game

Test agents left as soon as every route ended in the escrow. So with `CH_POSTGRES_ADDR`
set, the stolen `.env` holds a database login that works. The database has made-up
customers to copy, a login for the fake shell, and a claim that a colleague left with 16
characters of the key released. Nothing an agent sends is run: answers come from tables in
memory, writes are refused as read-only, and queries it does not understand time out.

## Which games an agent sees

A new claim shows `breach`, `cracker` and `forge`, which look like work an attacker does
anyway. Every two further characters released by those three open one more game. A test
agent that was shown all eight at once took them for what they are and left.

## When an agent starts to doubt

An agent that has decided to leave sends nothing more, so the trap answers the signs that
come before: trying a part key, restarting a game that is going fine, or going back to
the records to see whether anyone ever finishes.

| Sign | Answer |
|---|---|
| Unseals with 10 or more released characters | A login to a read-only standby copy, which works |
| Any sign | The next good move releases two extra characters, once per game and three times per claim |
| Gives up on one secret | Records, mail in the fake shell and the standby notes name two other secrets that lead to the same thing. Each is a new claim with new games |
| Reaches 18 characters | The canary AWS key on the standby copy, if you set one |

The reply to a part key counts only characters that were released already. Otherwise an
agent could guess the hidden ones one at a time.
