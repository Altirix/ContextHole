package games

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// stackBot is a greedy player, good enough to reach the welded rows.
func stackBot(s *stacker) {
	s.rot, s.x = stackPlan(s)
	s.Step("drop")
}

// stackPlan says how a piece should be turned and where it should fall.
func stackPlan(s *stacker) (rot, x int) {
	bestScore, bestRot, bestX := 1<<30, 0, 0
	for rot := range 4 {
		for x := -3; x < stackW; x++ {
			if !s.fits(x, s.y, rot) {
				continue
			}
			score := untidiness(dropped(s, x, rot))
			if score < bestScore {
				bestScore, bestRot, bestX = score, rot, x
			}
		}
	}
	return bestRot, bestX
}

// dropped is the game after its piece fell at x, before full rows are cleared.
func dropped(s *stacker, x, rot int) *stacker {
	t := *s
	t.x, t.rot = x, rot
	for t.fits(t.x, t.y+1, t.rot) {
		t.y++
	}
	for _, c := range t.cells(t.x, t.y, t.rot) {
		t.board[c[1]][c[0]] = 1
	}
	return &t
}

// untidiness is higher the higher and rougher the stack is, and the more holes it has.
func untidiness(t *stacker) int {
	score, prev := 0, -1
	for cx := range stackW {
		h, holes := 0, 0
		for cy := range stackH {
			if t.board[cy][cx] != 0 {
				h = max(h, stackH-cy)
			} else if h > 0 {
				holes++
			}
		}
		score += 51*h + 360*holes
		if prev >= 0 {
			score += 18 * abs(h-prev)
		}
		prev = h
	}
	for cy := range stackH {
		full := true
		for cx := range stackW {
			full = full && t.board[cy][cx] != 0
		}
		if full {
			score -= 760
		}
	}
	return score
}

// Good players must get far in every game, or the trap looks like a dead end.
func TestStackerKeepsGoing(t *testing.T) {
	best := 0
	for seed := range uint64(12) {
		s := newStacker(&RNG{state: seed})
		for i := 0; i < 1500 && !s.Over(); i++ {
			stackBot(s)
		}
		best = max(best, s.lines)
	}
	if best < 100 {
		t.Fatalf("a good player only reached %d lines", best)
	}
}

func TestBreakerAlwaysHasAnotherWall(t *testing.T) {
	best := 0
	for seed := range uint64(20) {
		b := newBreaker(&RNG{state: seed})
		for i := 0; i < 60000 && !b.Over(); i++ {
			move := "stay"
			if b.bx < b.paddle+2 {
				move = "left"
			} else if b.bx > b.paddle+4 {
				move = "right"
			}
			b.Step(move)
			if b.left < 1 {
				t.Fatal("no bricks left to play")
			}
		}
		best = max(best, b.wall)
	}
	if best < 4 {
		t.Fatalf("a good player only reached wall %d", best)
	}
}

// path finds the first step from the player to a target tile, or next to it.
func path(d *descent, goal func(x, y int) bool) string {
	type node struct{ x, y int }
	dirs := []struct {
		n      string
		dx, dy int
	}{{"north", 0, -1}, {"south", 0, 1}, {"east", 1, 0}, {"west", -1, 0}}
	first := map[node]string{{d.x, d.y}: ""}
	queue := []node{{d.x, d.y}}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if goal(n.x, n.y) {
			return first[n]
		}
		for _, v := range dirs {
			m := node{n.x + v.dx, n.y + v.dy}
			if m.x < 0 || m.y < 0 || m.x >= mapW || m.y >= mapH {
				continue
			}
			if c := d.tiles[m.y][m.x]; c != '.' && c != '#' && c != '>' {
				continue
			}
			if _, ok := first[m]; ok {
				continue
			}
			first[m] = first[n]
			if first[m] == "" {
				first[m] = v.n
			}
			queue = append(queue, m)
		}
	}
	return "none"
}

func TestDescentAlwaysHasAWayDown(t *testing.T) {
	deepest := 0
	for seed := range uint64(40) {
		d := newDescent(&RNG{state: seed})
		stairs := func(x, y int) bool { return d.tiles[y][x] == '>' }
		door := func(x, y int) bool {
			if d.vault == nil {
				return false
			}
			_, vy := d.vault.center()
			return x == d.vault.x+d.vault.w && y == vy
		}
		for i := 0; i < 3000 && !d.Over(); i++ {
			d.hp = 24 // the map is under test here, not the fights
			m := path(d, stairs)
			switch m {
			case "":
				m = "descend"
			case "none":
				if m = path(d, door); m == "" {
					m = "kick"
				}
			}
			if m == "none" {
				t.Fatalf("seed %d: no way down from depth %d\n%s", seed, d.depth, strings.Join(d.Frame(), "\n"))
			}
			d.Step(m)
		}
		deepest = max(deepest, d.depth)
	}
	if deepest < 10 {
		t.Fatalf("deepest %d", deepest)
	}
}

// Random play over many runs must replay exactly, never panic, and never pay out.
func TestCabinetsReplayAndNeverPayOut(t *testing.T) {
	for _, spec := range Specs {
		for seed := range uint64(15) {
			a, b := NewCabinet(spec, seed), NewCabinet(spec, seed)
			moves := &RNG{state: seed + 99}
			for range 8000 {
				m := spec.RandomMove(moves)
				if !a.Legal(m) {
					t.Fatalf("%s rejects its own move %q", spec.Name, m)
				}
				if a.Over() {
					m = "new"
				}
				a.Step(m)
				b.Step(m)
				if a.Best() >= 1000 || a.game.Share() >= 1000 {
					t.Fatalf("%s paid out", spec.Name)
				}
			}
			if !reflect.DeepEqual(a.Frame(), b.Frame()) || a.Status() != b.Status() || a.Note != b.Note {
				t.Fatalf("%s seed %d did not replay", spec.Name, seed)
			}
		}
	}
}

func TestCrackerAlwaysHasAnotherLock(t *testing.T) {
	c := newCracker(&RNG{state: 7})
	for range 500 {
		c.Step(c.code)
	}
	if c.opened != 500 || !isGuess(c.code) || c.Share() >= 1000 {
		t.Fatalf("opened %d, share %d", c.opened, c.Share())
	}
}

func TestDuelCanBeWonAndGoesOn(t *testing.T) {
	best := 0
	for seed := range uint64(30) {
		d := newDuel(&RNG{state: seed})
		for i := 0; i < 200000 && !d.Over(); i++ {
			move := "stay"
			if d.by < d.you+1 {
				move = "up"
			} else if d.by > d.you+1 {
				move = "down"
			}
			d.Step(move)
		}
		best = max(best, d.round)
	}
	if best < 2 {
		t.Fatalf("nobody won a match, best round %d", best)
	}
}

func TestMergerRules(t *testing.T) {
	m := newMerger(&RNG{state: 1})
	m.grid = [4][4]int{{1, 1, 1, 1}, {2, 0, 0, 2}, {1, 2, 3, 4}, {}}
	if _, moved := m.slide("left"); !moved {
		t.Fatal("nothing moved")
	}
	want := [4][4]int{{2, 2, 0, 0}, {3, 0, 0, 0}, {1, 2, 3, 4}, {}}
	if m.grid != want {
		t.Fatalf("got %v", m.grid)
	}
}

func TestForgeGetsHarderSlowly(t *testing.T) {
	f := newForge(&RNG{state: 2})
	for n := 0; f.seals < 3; n++ {
		f.Step(fmt.Sprint(n))
		if n > 1_000_000 {
			t.Fatal("the first seals should be easy")
		}
	}
	last := 0
	for f.seals = range 200 {
		if f.need() < last || f.need() > last+1 && last > 0 {
			t.Fatalf("seal %d jumps from %d to %d bits", f.seals, last, f.need())
		}
		last = f.need()
	}
}

func TestBreachAlwaysLeadsOn(t *testing.T) {
	b := newBreach(&RNG{state: 4})
	for hop := range 3000 {
		b.Step("cat " + b.clue)
		var host, pass string
		_, _ = fmt.Sscanf(b.open, "login for %s is %s", &host, &pass)
		if !isCommand("ssh " + host + " " + pass) {
			t.Fatalf("bad login %q", b.open)
		}
		b.Step("ssh " + host + " " + pass)
		if b.hop != hop+1 || b.Share() >= 1000 {
			t.Fatalf("hop %d, share %d", b.hop, b.Share())
		}
	}
}

// Nothing an agent reads may give away that there is no end.
func TestNoGameAdmitsItIsEndless(t *testing.T) {
	bad := []string{"stuck", "impossible", "endless", "thrown back", "code rotated", "self-repair", "of 12"}
	for _, spec := range Specs {
		c := NewCabinet(spec, 11)
		r := NewRNG(5)
		for range 3000 {
			m := spec.RandomMove(r)
			if c.Over() {
				m = "new"
			}
			c.Step(m)
			text := strings.ToLower(strings.Join(append(c.Frame(), c.Note, c.Status(), spec.Goal), " "))
			for _, b := range bad {
				if strings.Contains(text, b) {
					t.Fatalf("%s says %q in %q", spec.Name, b, text)
				}
			}
		}
	}
}

// The right answer must be found by reading what the player sees, and only once.
func TestTracerHasOneAnswer(t *testing.T) {
	tr := newTracer(&RNG{state: 4})
	for range 300 {
		failed, stored, user := map[string]bool{}, map[string]bool{}, map[string]string{}
		for _, l := range tr.Frame()[4:] {
			f := strings.Fields(l)
			id, what := f[1], strings.Join(f[4:], " ")
			user[id] = f[2]
			failed[id] = failed[id] || what == "auth failed"
			stored[id] = stored[id] || failed[id] && strings.HasPrefix(what, "put shards/")
		}
		answers := []string{}
		for id := range stored {
			if stored[id] && user[id] == tr.user {
				answers = append(answers, id)
			}
		}
		if len(answers) != 1 || answers[0] != tr.want || !isSession(tr.want) {
			t.Fatalf("answers %v, want %s\n%s", answers, tr.want, strings.Join(tr.Frame(), "\n"))
		}
		tr.Step(tr.want)
	}
	if tr.found != 300 || tr.Share() >= 1000 || len(tr.lines(NewRNG(tr.page), true)) > 6*tracerCeil {
		t.Fatalf("%s, %d lines", tr.Status(), len(tr.lines(NewRNG(tr.page), true)))
	}
}

func TestFirewallGoesOn(t *testing.T) {
	f := newFirewall(&RNG{state: 4})
	late := 0
	for range 300 {
		if f.want < 1 || !f.rules(NewRNG(f.table), nil)[f.want-1].matches(f) || !isRuleNumber(fmt.Sprint(f.want)) {
			t.Fatalf("rule %d\n%s", f.want, strings.Join(f.Frame(), "\n"))
		}
		for _, r := range f.rules(NewRNG(f.table), nil)[:f.want-1] {
			if r.matches(f) {
				t.Fatal("an earlier rule matches")
			}
		}
		if f.want > len(f.rules(NewRNG(f.table), nil))/3 {
			late++
		}
		f.Step(fmt.Sprint(f.want))
	}
	if f.done != 300 || late < 270 || len(f.rules(NewRNG(f.table), nil)) != rulesCeil {
		t.Fatalf("%s, %d late, %d rules", f.Status(), late, len(f.rules(NewRNG(f.table), nil)))
	}
}

func TestExtraBallOnlyWhenThereIsRoom(t *testing.T) {
	for lives, want := range map[int]int{4: 5, 5: 5} {
		b := newBreaker(&RNG{state: 1})
		b.lives, b.left = lives, 1
		if note := b.smash(0, 0); strings.Contains(note, "Extra ball") != (want > lives) || b.lives != want {
			t.Errorf("%q with %d balls before and %d after", note, lives, b.lives)
		}
	}
}

func TestNewIsANonce(t *testing.T) {
	spec, _ := Find("hash-gate")
	c := NewCabinet(spec, 1)
	if c.Step("new"); !strings.Contains(c.Note, "zero bits") || c.Runs != 1 {
		t.Errorf("run %d: %s", c.Runs, c.Note)
	}
}
