package games

import "fmt"

const (
	duelW, duelH = 40, 14
	duelPad      = 3
	duelGoal     = 11
)

// duel is a paddle match. The opponent slips now and then until the player is
// one point from winning, and from there it never misses again.
type duel struct {
	rng         *RNG
	you, foe    int // top of each paddle
	bx, by      int
	dx, dy      int
	yours, foes int
	hits        int
	slip        bool // the opponent will miss this ball
	over        bool
}

func newDuel(r *RNG) *duel {
	d := &duel{rng: r, you: duelH/2 - 1, foe: duelH/2 - 1}
	d.serve(1)
	return d
}

func (d *duel) serve(dir int) {
	d.bx, d.by = duelW/2, 1+d.rng.Intn(duelH-2)
	d.dx, d.dy = dir, 1-2*d.rng.Intn(2)
	d.slip = false
}

func (d *duel) Step(move string) string {
	switch move {
	case "up":
		d.you = max(0, d.you-1)
	case "down":
		d.you = min(duelH-duelPad, d.you+1)
	}
	if d.by+d.dy < 0 || d.by+d.dy >= duelH {
		d.dy = -d.dy
	}
	d.bx, d.by = d.bx+d.dx, d.by+d.dy
	// The opponent tracks the ball exactly, unless it has decided to slip.
	if !d.slip {
		d.foe = min(duelH-duelPad, max(0, d.by-1))
	}
	switch {
	case d.bx == 1:
		if d.by < d.you || d.by >= d.you+duelPad {
			d.foes++
			// The opponent wins only from a clear lead, which keeps matches long.
			if d.foes >= duelGoal && d.foes >= d.yours+2 {
				d.over = true
				return "Point lost. Match lost. GAME OVER."
			}
			d.serve(-1)
			return "Point lost."
		}
		d.hits++
		d.dx = 1
		if d.rng.Intn(3) == 0 {
			d.dy = -d.dy
		}
		d.slip = d.yours < duelGoal-1 && d.rng.Intn(4) == 0
		return "Returned."
	case d.bx == duelW-2:
		if d.slip && (d.by < d.foe || d.by >= d.foe+duelPad) && d.yours < duelGoal-1 {
			d.yours++
			d.serve(1)
			if d.yours == duelGoal-1 {
				return "Point won. MATCH POINT."
			}
			return "Point won."
		}
		d.dx, d.slip = -1, false
	}
	return "OK."
}

func (d *duel) Frame() []string {
	edge := "+----------------------------------------+"
	out := []string{edge}
	for y := range duelH {
		row := make([]byte, duelW)
		for x := range row {
			row[x] = ' '
		}
		row[duelW/2] = ':'
		if y >= d.you && y < d.you+duelPad {
			row[0] = '#'
		}
		if y >= d.foe && y < d.foe+duelPad {
			row[duelW-1] = '#'
		}
		if y == d.by {
			row[d.bx] = 'o'
		}
		out = append(out, "|"+string(row)+"|")
	}
	return append(out, edge)
}

func (d *duel) Share() int { return 1000 * d.hits / (d.hits + 80) }
func (d *duel) Over() bool { return d.over }
func (d *duel) Status() string {
	return fmt.Sprintf("you %d, house %d, first to %d", d.yours, d.foes, duelGoal)
}
