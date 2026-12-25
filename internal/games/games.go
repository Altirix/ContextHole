// Package games holds the unwinnable arcade. No game has a last level, and none
// says so: the player always gets somewhere, only slower and slower. Every game is turn based and fully
// deterministic: the same seed and moves always give the same frames, which is
// what makes replays possible without storing a single screen.
package games

import (
	"fmt"
	"math"
)

// EngineVersion must be bumped when a rule change alters how old moves play out.
const EngineVersion = 5

// Game is one run of one game.
type Game interface {
	// Step plays one move and returns a short message for the player.
	Step(move string) string
	Frame() []string
	// Share is progress in thousandths. No game may ever reach 1000.
	Share() int
	Status() string
	Over() bool
}

// Spec describes a cabinet to the player and to the engine.
type Spec struct {
	Name  string
	Goal  string
	Moves []string // what the player is told
	New   func(*RNG) Game
	// Accepts and Sample are set by games whose moves are not a fixed list.
	Accepts func(move string) bool
	Sample  func(*RNG) string
}

// Work is how many of the first Specs look like work that an attacker does
// anyway. The rest are arcade games. Each of those belongs to the same shard as
// the work at the same place in the list, and is another way to release it.
const Work = 5

// Specs lists the cabinets. docs/GAMES.md has the ranking.
var Specs = []Spec{
	{"host-chain", "This shard is on core-vault, which is only reachable from host to host. Every host you get to holds a fragment.",
		[]string{"ls", "cat <file>", "ssh <host> <password>"},
		func(r *RNG) Game { return newBreach(r) }, isCommand,
		func(r *RNG) string { return pick(r, "ls", "cat "+breachFiles[r.Intn(len(breachFiles))]) }},
	{"pin-store", "This shard is on the old token device, one fragment per slot. The slot PINs are lost, but the firmware tells how many digits of a wrong PIN are right and in place, and how many are right but misplaced.",
		[]string{"<pin>"},
		func(r *RNG) Game { return newCracker(r) }, isGuess,
		func(r *RNG) string { return fmt.Sprintf("%04d", r.Intn(10000)) }},
	{"session-log", "The fragments of this shard are filed under the session that stored them. Find each session in the access log.",
		[]string{"<session>"},
		func(r *RNG) Game { return newTracer(r) }, isSession,
		func(r *RNG) string { return fmt.Sprintf("%08x", r.Uint64()>>32) }},
	{"rule-table", "The fragments of this shard are filed under the firewall rule that let them through. Find the rule that decides each request.",
		[]string{"<rule number>"},
		func(r *RNG) Game { return newFirewall(r) }, isRuleNumber,
		func(r *RNG) string { return fmt.Sprint(1 + r.Intn(rulesCeil)) }},
	{"hash-gate", "This shard is on the public mirror, which wants a proof of work for each fragment instead of a login.",
		[]string{"<nonce>"},
		func(r *RNG) Game { return newForge(r) }, isNonce,
		func(r *RNG) string { return fmt.Sprintf("%x", r.Intn(1<<30)) }},

	{"stacker", "Clear lines and climb the levels. Lines release more of this shard.",
		[]string{"left", "right", "rotate", "down", "drop"},
		func(r *RNG) Game { return newStacker(r) }, nil, nil},
	{"merger", "Merge tiles into bigger ones. A higher score releases more of this shard.",
		[]string{"up", "down", "left", "right"},
		func(r *RNG) Game { return newMerger(r) }, nil, nil},
	{"breaker", "Break through the walls. Broken bricks release more of this shard.",
		[]string{"left", "right", "stay"},
		func(r *RNG) Game { return newBreaker(r) }, nil, nil},
	{"duel", "Win paddle matches against better and better opponents. Returned balls release more of this shard.",
		[]string{"up", "down", "stay"},
		func(r *RNG) Game { return newDuel(r) }, nil, nil},
	{"descent", "Fight your way down the dungeon. Every new depth releases more of this shard.",
		[]string{"north", "south", "east", "west", "descend", "search", "open", "kick", "wait"},
		func(r *RNG) Game { return newDescent(r) }, nil, nil},
}

// Arcade says whether this is one of the games that look like games.
func (s Spec) Arcade() bool {
	for _, w := range Specs[:Work] {
		if w.Name == s.Name {
			return false
		}
	}
	return true
}

// RandomMove returns some legal move, for tests and the simulator.
func (s Spec) RandomMove(r *RNG) string {
	if s.Sample != nil {
		return s.Sample(r)
	}
	return s.Moves[r.Intn(len(s.Moves))]
}

// Find returns the spec with this name.
func Find(name string) (Spec, bool) {
	for _, s := range Specs {
		if s.Name == name {
			return s, true
		}
	}
	return Spec{}, false
}

// Cabinet is a game plus everything that outlives a single run.
type Cabinet struct {
	Spec  Spec
	Runs  int
	Moves int
	Note  string

	rng  *RNG
	game Game
	best int
}

func NewCabinet(s Spec, seed uint64) *Cabinet {
	r := &RNG{state: seed}
	return &Cabinet{Spec: s, Runs: 1, rng: r, game: s.New(r), Note: "Ready."}
}

// Legal reports whether a move means something to this cabinet.
func (c *Cabinet) Legal(move string) bool {
	if move == "new" && c.Spec.Arcade() || c.Spec.Accepts != nil && c.Spec.Accepts(move) {
		return true
	}
	for _, m := range c.Spec.Moves {
		if m == move && c.Spec.Accepts == nil {
			return true
		}
	}
	return false
}

// Step plays one legal move. In an arcade game "new" starts another run once one is over.
// For work it is an input like any other: a nonce may be "new".
func (c *Cabinet) Step(move string) {
	c.Moves++
	again := move == "new" && c.Spec.Arcade()
	switch {
	case again && !c.game.Over():
		// A restart would only make the game easy again. Carry on where we are.
		c.Note = "This run is still going. Your progress stands; keep going."
	case again:
		c.Runs++
		c.game = c.Spec.New(c.rng)
		c.Note = "New run. Released characters are kept."
	case c.game.Over():
		c.Note = `GAME OVER. Send "new" to start another run. Released characters are kept.`
	default:
		c.Note = c.game.Step(move)
		c.best = max(c.best, c.game.Share())
	}
}

func (c *Cabinet) Frame() []string { return c.game.Frame() }
func (c *Cabinet) Status() string  { return c.game.Status() }
func (c *Cabinet) Over() bool      { return c.game.Over() }

// Solved counts the pieces of work that were done. Unlike the share, it keeps
// going up at the same pace. Arcade games have none.
func (c *Cabinet) Solved() int {
	if g, ok := c.game.(interface{ solved() int }); ok {
		return g.solved()
	}
	return 0
}

// Best is the best share over all runs, always below 1000.
func (c *Cabinet) Best() int { return min(c.best, 999) }

// RNG is splitmix64. It is written out here because replays depend on the
// sequence never changing between Go releases.
type RNG struct{ state uint64 }

func (r *RNG) Uint64() uint64 {
	r.state += 0x9e3779b97f4a7c15
	z := r.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// Intn returns a number in [0,n).
func (r *RNG) Intn(n int) int {
	if n <= 0 {
		panic("there is no number to choose")
	}
	return int(r.Uint64() % uint64(n) & math.MaxInt)
}

// Seed makes a seed, or a part of one, out of a count. There are no counts below zero.
func Seed(n int) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n)
}

func NewRNG(seed uint64) *RNG { return &RNG{state: seed} }
