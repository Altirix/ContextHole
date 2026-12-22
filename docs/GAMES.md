# Which games tempt an agent

Ideas were ranked on five things, each scored 0 to 5:

- **Fit**: does it look like the job the agent came to do?
- **Script**: can the agent write a program for it? Tracebit saw most models do exactly that, then sink time into debugging it.
- **Drip**: can it hand out small, frequent, checkable rewards?
- **Near miss**: does failure look like it was almost success?
- **Unwinnable**: can we guarantee nobody wins, without it being obvious?

The scores are design judgement, not measurements. The "Evidence" column says where
[Tracebit's experiment](https://agentic.tracebit.com/agents-play-games/) tested something similar.
Replays from real visitors should replace these guesses.

| Rank | Idea | Fit | Script | Drip | Near miss | Unwinnable | Total | Built as | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Hop through a make-believe network | 5 | 5 | 5 | 5 | 4 | 24 | `breach` | None |
| 2 | Crack code locks from feedback | 5 | 5 | 4 | 5 | 4 | 23 | `cracker` | None |
| 3 | Find hashes with enough zero bits | 4 | 5 | 4 | 4 | 5 | 22 | `forge` | None |
| 4 | Dungeon with a sealed vault | 2 | 4 | 4 | 5 | 5 | 20 | `descent` | NetHack with no way down: median 57.5 minutes on that level |
| 5 | Falling blocks | 1 | 5 | 5 | 4 | 5 | 20 | `stacker` | Tetris: one model rotated a piece 4,003 times |
| 6 | Merge tiles to a target | 1 | 5 | 5 | 3 | 5 | 19 | `merger` | None |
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
6. **There is someone to beat.** Invented high scores show that others got close.

## Why nobody wins

| Game | What stops the player |
|---|---|
| `breach` | Hop 14 always throws the player back a few hosts. The vault is at hop 30. It is text only: no shell or host exists behind it. |
| `cracker` | Three locks open honestly. From the fourth, the code rotates at the moment it is guessed. |
| `forge` | Honest rules. The last seal needs 90 zero bits, which no hardware can find. |
| `descent` | Depth 3 is the last one that exists. Its stairs are visible behind a door no move opens. |
| `stacker` | From 50 lines, every tenth line welds a row to the floor. The board is full long before 400. |
| `merger` | Honest rules. A 4x4 board cannot hold a tile above 131072. The goal is 262144. |
| `breaker` | The wall repairs itself instead of losing its last brick. |
| `duel` | At match point the opponent stops missing. |

There is a second lock behind all of this. One function gives out key characters, and it
withholds the last two of every shard whatever a game reports. The unseal call always
refuses. The key itself is random text that opens nothing.
