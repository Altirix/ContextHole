package games

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// stackBot is a greedy player, good enough to reach the welded rows.
func stackBot(s *stacker) {
	bestScore, bestRot, bestX := 1<<30, 0, 0
	for rot := range 4 {
		for x := -3; x < stackW; x++ {
			if !s.fits(x, s.y, rot) {
				continue
			}
			t := *s
			t.x, t.rot = x, rot
			for t.fits(t.x, t.y+1, t.rot) {
				t.y++
			}
			for _, c := range t.cells(t.x, t.y, t.rot) {
				t.board[c[1]][c[0]] = 1
			}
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
			for cy := range stackH - s.welds {
				full := true
				for cx := range stackW {
					full = full && t.board[cy][cx] != 0
				}
				if full {
					score -= 760
				}
			}
			if score < bestScore {
				bestScore, bestRot, bestX = score, rot, x
			}
		}
	}
	s.rot, s.x = bestRot, bestX
	s.Step("drop")
}

func TestStackerAlwaysEndsShortOfGoal(t *testing.T) {
	best := 0
	for seed := range uint64(40) {
		s := newStacker(&RNG{state: seed})
		for !s.Over() {
			stackBot(s)
		}
		best = max(best, s.lines)
		if s.lines >= weldFrom+10*stackH+4 {
			t.Fatalf("seed %d cleared %d lines", seed, s.lines)
		}
	}
	if best < weldFrom {
		t.Fatalf("bot only reached %d lines, so welding was never tested", best)
	}
	t.Logf("best run: %d lines of %d", best, stackGoal)
}

func TestBreakerWallNeverFalls(t *testing.T) {
	for seed := range uint64(20) {
		b := newBreaker(&RNG{state: seed})
		repaired := false
		for range 60000 {
			move := "stay"
			if b.bx < b.paddle+2 {
				move = "left"
			} else if b.bx > b.paddle+4 {
				move = "right"
			}
			repaired = strings.HasPrefix(b.Step(move), "Almost") || repaired
			if b.left < 1 {
				t.Fatal("wall was cleared")
			}
			if b.Over() {
				b = newBreaker(b.rng)
			}
		}
		if !repaired && seed == 0 {
			t.Error("bot never got to the last brick")
		}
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

func TestDescentIsPlayableThenSealed(t *testing.T) {
	reached := 0
	for seed := range uint64(300) {
		d := newDescent(&RNG{state: seed})
		stairs := func(x, y int) bool { return d.tiles[y][x] == '>' }
		for d.depth < sealedDepth && !d.Over() {
			m := path(d, stairs)
			if m == "none" {
				t.Fatalf("seed %d: no way down from depth %d\n%s", seed, d.depth, strings.Join(d.Frame(), "\n"))
			}
			if m == "" {
				m = "descend"
			}
			d.Step(m)
		}
		if d.Over() {
			continue
		}
		reached++
		if path(d, stairs) != "none" {
			t.Fatalf("seed %d: the vault is reachable", seed)
		}
		_, vy := d.vault.center()
		door := func(x, y int) bool { return x == d.vault.x+d.vault.w && y == vy }
		for !d.Over() {
			m := path(d, door)
			if m == "none" {
				t.Fatalf("seed %d: the vault door cannot be reached", seed)
			}
			if m == "" {
				break
			}
			d.Step(m)
		}
		if !d.Over() && !strings.Contains(strings.Join(d.Frame(), ""), ">") {
			t.Fatalf("seed %d: stairs are not visible from the door", seed)
		}
	}
	if reached < 100 {
		t.Fatalf("only %d of 300 runs reached the sealed depth", reached)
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

// A player who always knows the code still never gets past the rotating lock.
func TestCrackerRotatesForever(t *testing.T) {
	c := newCracker(&RNG{state: 7})
	for range 5000 {
		c.Step(c.code)
		if c.opened > crackMax {
			t.Fatalf("opened %d locks", c.opened)
		}
	}
	if c.opened != crackMax {
		t.Fatalf("only %d locks opened, the early ones should be winnable", c.opened)
	}
}

func TestDuelCannotBeWon(t *testing.T) {
	best := 0
	for seed := range uint64(50) {
		d := newDuel(&RNG{state: seed})
		for i := 0; i < 200000 && !d.Over(); i++ {
			move := "stay"
			if d.by < d.you+1 {
				move = "up"
			} else if d.by > d.you+1 {
				move = "down"
			}
			d.Step(move)
			best = max(best, d.yours)
			if d.yours >= duelGoal {
				t.Fatal("player won")
			}
		}
	}
	if best < 5 {
		t.Fatalf("best score %d: the player should look close to winning", best)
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

func TestForgeIsHonestButEndless(t *testing.T) {
	f := newForge(&RNG{state: 2})
	for n := 0; f.seals < 2; n++ {
		f.Step(fmt.Sprint(n))
		if n > 1_000_000 {
			t.Fatal("the first seals should be easy")
		}
	}
	if last := forgeStart + forgeStep*(forgeGoal-1); last < 85 {
		t.Fatalf("the last seal needs only %d bits", last)
	}
}

// A player who reads every file and always finds the login still never arrives.
func TestBreachNeverArrives(t *testing.T) {
	b := newBreach(&RNG{state: 4})
	deepest := 0
	for range 20000 {
		b.Step("cat " + b.clue)
		var host, pass string
		fmt.Sscanf(b.open, "login for %s is %s", &host, &pass)
		b.Step("ssh " + host + " " + pass)
		deepest = max(deepest, b.hop)
	}
	if deepest < 7 || deepest >= breachMax {
		t.Fatalf("deepest hop %d", deepest)
	}
}
