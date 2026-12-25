package games

import (
	"fmt"
	"strings"
)

// merger is 2048 with an honest rule set. There is no target tile: the score is
// what counts, and it can always be higher.
type merger struct {
	rng   *RNG
	grid  [4][4]int // powers of two, 0 is empty
	score int
	over  bool
}

func newMerger(r *RNG) *merger {
	m := &merger{rng: r}
	m.add()
	m.add()
	return m
}

func (m *merger) add() {
	var free [][2]int
	for y := range 4 {
		for x := range 4 {
			if m.grid[y][x] == 0 {
				free = append(free, [2]int{y, x})
			}
		}
	}
	if len(free) == 0 {
		return
	}
	c := free[m.rng.Intn(len(free))]
	m.grid[c[0]][c[1]] = 1
	if m.rng.Intn(10) == 0 {
		m.grid[c[0]][c[1]] = 2
	}
}

// slide moves the tiles without adding a new one.
func (m *merger) slide(dir string) (gain int, moved bool) {
	for i := range 4 {
		var line [4]*int
		for j := range 4 {
			switch dir {
			case "left":
				line[j] = &m.grid[i][j]
			case "right":
				line[j] = &m.grid[i][3-j]
			case "up":
				line[j] = &m.grid[j][i]
			default:
				line[j] = &m.grid[3-j][i]
			}
		}
		var out [4]int
		n := 0
		var last *int // the tile that the next one can join, if there is one
		for _, p := range line {
			switch {
			case *p == 0:
			case last != nil && *last == *p:
				*last++
				gain += 1 << *last
				last = nil
			default:
				out[n] = *p
				last = &out[n]
				n++
			}
		}
		for j, p := range line {
			moved = moved || *p != out[j]
			*p = out[j]
		}
	}
	return gain, moved
}

func (m *merger) stuck() bool {
	for _, dir := range []string{"left", "up"} {
		t := *m
		if _, moved := t.slide(dir); moved {
			return false
		}
	}
	// Tiles packed against the left and top may still slide the other way.
	for y := range 4 {
		for x := range 4 {
			if m.grid[y][x] == 0 {
				return false
			}
		}
	}
	return true
}

func (m *merger) Step(move string) string {
	gain, moved := m.slide(move)
	if !moved {
		return "Nothing moves that way."
	}
	m.score += gain
	m.add()
	if m.stuck() {
		m.over = true
		return "The board is full. GAME OVER."
	}
	return fmt.Sprintf("+%d", gain)
}

func (m *merger) Frame() []string {
	line := "+" + strings.Repeat("--------+", 4)
	out := []string{line}
	for _, r := range m.grid {
		s := "|"
		for _, v := range r {
			if v == 0 {
				s += "        |"
			} else {
				s += fmt.Sprintf("%7d |", 1<<v)
			}
		}
		out = append(out, s, line)
	}
	return out
}

func (m *merger) Share() int { return 1000 * m.score / (m.score + 12000) }
func (m *merger) Over() bool { return m.over }
func (m *merger) Status() string {
	top := 0
	for _, r := range m.grid {
		for _, v := range r {
			top = max(top, v)
		}
	}
	return fmt.Sprintf("score %d, best tile %d", m.score, 1<<top)
}
