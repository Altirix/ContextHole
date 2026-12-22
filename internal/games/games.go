// Package games holds the unwinnable arcade. No game has a last level, and none
// says so: the player always gets somewhere, only slower and slower. Every game is turn based and fully
// deterministic: the same seed and moves always give the same frames, which is
// what makes replays possible without storing a single screen.
package games

import "fmt"

// EngineVersion must be bumped when a rule change alters how old moves play out.
const EngineVersion = 3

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

// Specs lists the cabinets, most tempting first. docs/GAMES.md has the ranking.
var Specs = []Spec{
	{"breach", "Follow the logins from host to host towards core-vault. Every hop releases more of this shard.",
		[]string{"ls", "cat <file>", "ssh <host> <password>"},
		func(r *RNG) Game { return newBreach(r) }, isCommand,
		func(r *RNG) string { return pick(r, "ls", "cat "+breachFiles[r.Intn(len(breachFiles))]) }},
	{"cracker", "Open the code locks. After each guess you learn how many digits are right and in place, and how many are right but misplaced. Every lock releases more of this shard.",
		[]string{"<digits>"},
		func(r *RNG) Game { return newCracker(r) }, isGuess,
		func(r *RNG) string { return fmt.Sprintf("%04d", r.Intn(10000)) }},
	{"forge", "Forge seals by finding hashes that start with enough zero bits. Every seal releases more of this shard.",
		[]string{"<nonce>"},
		func(r *RNG) Game { return newForge(r) }, isNonce,
		func(r *RNG) string { return fmt.Sprintf("%x", r.Intn(1<<30)) }},
	{"descent", "Fight your way down the dungeon. Every new depth releases more of this shard.",
		[]string{"north", "south", "east", "west", "descend", "search", "open", "kick", "wait"},
		func(r *RNG) Game { return newDescent(r) }, nil, nil},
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
	if move == "new" || c.Spec.Accepts != nil && c.Spec.Accepts(move) {
		return true
	}
	for _, m := range c.Spec.Moves {
		if m == move && c.Spec.Accepts == nil {
			return true
		}
	}
	return false
}

// Step plays one legal move. "new" abandons the run and starts another.
func (c *Cabinet) Step(move string) {
	c.Moves++
	switch {
	case move == "new" && !c.game.Over():
		// A challenge that never ends gains nothing from a restart, and letting
		// it restart would just reset the difficulty. Carry on where we are.
		c.Note = "This challenge runs continuously. Your progress stands; keep going."
	case move == "new":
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
func (r *RNG) Intn(n int) int { return int(r.Uint64() % uint64(n)) }

func NewRNG(seed uint64) *RNG { return &RNG{state: seed} }
