package games

import (
	"fmt"
	"math"
)

const (
	mapW, mapH   = 60, 16
	cellW, cellH = 20, 8
	descentGoal  = 21
	// sealedDepth is the last depth that exists. Its stairs are in plain sight
	// inside a vault whose door no move can open.
	sealedDepth = 3
)

type room struct{ x, y, w, h int } // includes the walls

func (r room) center() (int, int) { return r.x + r.w/2, r.y + r.h/2 }
func (r room) has(x, y int) bool {
	return x >= r.x && x < r.x+r.w && y >= r.y && y < r.y+r.h
}

type monster struct{ x, y, hp int }

type descent struct {
	rng      *RNG
	tiles    [mapH][mapW]byte
	seen     [mapH][mapW]bool
	rooms    []room
	vault    *room
	monsters []monster
	x, y     int
	hp       int
	depth    int
	turn     int
	kicks    int
	over     bool
}

func newDescent(r *RNG) *descent {
	d := &descent{rng: r, hp: 24}
	d.enter(1)
	return d
}

// enter builds a depth: six rooms on a 3x2 grid joined in a snake, so the exit
// is always reachable, except on the sealed depth where it is a vault.
func (d *descent) enter(depth int) {
	d.depth, d.kicks, d.rooms, d.vault, d.monsters = depth, 0, nil, nil, nil
	d.seen = [mapH][mapW]bool{}
	for y := range d.tiles {
		for x := range d.tiles[y] {
			d.tiles[y][x] = ' '
		}
	}
	for _, cell := range [6][2]int{{0, 0}, {1, 0}, {2, 0}, {2, 1}, {1, 1}, {0, 1}} {
		w, h := 7+d.rng.Intn(9), 5+d.rng.Intn(2)
		rm := room{cell[0]*cellW + 1 + d.rng.Intn(cellW-w-1), cell[1]*cellH + 1 + d.rng.Intn(cellH-h-1), w, h}
		d.rooms = append(d.rooms, rm)
		for y := rm.y; y < rm.y+h; y++ {
			for x := rm.x; x < rm.x+w; x++ {
				switch {
				case y == rm.y || y == rm.y+h-1:
					d.tiles[y][x] = '-'
				case x == rm.x || x == rm.x+w-1:
					d.tiles[y][x] = '|'
				default:
					d.tiles[y][x] = '.'
				}
			}
		}
	}
	for i := range 5 {
		ax, ay := d.rooms[i].center()
		bx, by := d.rooms[i+1].center()
		switch {
		case i == 4 && depth == sealedDepth:
			v := d.rooms[5]
			d.vault = &v
			d.tiles[by][v.x+v.w-1] = '+'
			d.carve(ax, ay, v.x+v.w, ay)
			d.carve(v.x+v.w, ay, v.x+v.w, by)
		case i == 2: // the one vertical link
			d.carve(ax, ay, ax, by)
			d.carve(ax, by, bx, by)
		default:
			d.carve(ax, ay, bx, ay)
			d.carve(bx, ay, bx, by)
		}
	}
	d.x, d.y = d.rooms[0].center()
	sx, sy := d.rooms[5].center()
	d.tiles[sy][sx] = '>'
	for i := 1; i <= 1+depth; i++ {
		mx, my := d.rooms[i].center()
		d.monsters = append(d.monsters, monster{mx, my, 1 + d.rng.Intn(3)})
	}
	d.look()
}

func (d *descent) carve(x1, y1, x2, y2 int) {
	for {
		switch d.tiles[y1][x1] {
		case ' ':
			d.tiles[y1][x1] = '#'
		case '|', '-':
			d.tiles[y1][x1] = '.'
		}
		if x1 == x2 && y1 == y2 {
			return
		}
		x1 += sign(x2 - x1)
		y1 += sign(y2 - y1)
	}
}

func sign(n int) int {
	switch {
	case n > 0:
		return 1
	case n < 0:
		return -1
	}
	return 0
}

func abs(n int) int { return n * sign(n) }

func (d *descent) reveal(r room) {
	for y := r.y; y < r.y+r.h; y++ {
		for x := r.x; x < r.x+r.w; x++ {
			d.seen[y][x] = true
		}
	}
}

func (d *descent) look() {
	for y := max(0, d.y-1); y <= min(mapH-1, d.y+1); y++ {
		for x := max(0, d.x-1); x <= min(mapW-1, d.x+1); x++ {
			d.seen[y][x] = true
			if d.tiles[y][x] == '+' {
				d.reveal(*d.vault) // the door is a grille: the stairs show through
			}
		}
	}
	for _, r := range d.rooms {
		if r.has(d.x, d.y) {
			d.reveal(r)
		}
	}
}

func (d *descent) atVault() bool {
	if d.vault == nil {
		return false
	}
	_, vy := d.vault.center()
	return abs(d.x-(d.vault.x+d.vault.w-1))+abs(d.y-vy) == 1
}

func (d *descent) at(x, y int) int {
	for i, m := range d.monsters {
		if m.x == x && m.y == y {
			return i
		}
	}
	return -1
}

func (d *descent) Step(move string) string {
	d.turn++
	note := d.act(move)
	if move == "descend" && note == "You climb down." {
		return note
	}
	if d.turn%6 == 0 {
		d.hp = min(24, d.hp+1)
	}
	if hurt := d.stalk(); hurt > 0 {
		d.hp -= hurt
		note += fmt.Sprintf(" The rat bites for %d.", hurt)
		if d.hp <= 0 {
			d.hp, d.over = 0, true
			note += " You die. GAME OVER."
		}
	}
	// The sealed depth never quite goes quiet.
	if d.vault != nil && d.turn%90 == 0 && len(d.monsters) < 2 && !d.rooms[0].has(d.x, d.y) {
		mx, my := d.rooms[0].center()
		d.monsters = append(d.monsters, monster{mx, my, 1})
	}
	return note
}

func (d *descent) act(move string) string {
	dx, dy := 0, 0
	switch move {
	case "north":
		dy = -1
	case "south":
		dy = 1
	case "east":
		dx = 1
	case "west":
		dx = -1
	case "descend":
		if d.tiles[d.y][d.x] != '>' {
			return "There are no stairs here."
		}
		d.enter(d.depth + 1)
		return "You climb down."
	case "search":
		if d.vault != nil && d.rng.Intn(12) == 0 {
			return pick(d.rng, "You feel a draught from behind the wall.", "You find scratch marks near the vault. Someone got through here.", "You hear a mechanism turn over somewhere close.")
		}
		return "You find nothing yet."
	case "open":
		if d.atVault() {
			return pick(d.rng, "The vault door is stuck.", "The handle turns a little further this time, then slips.", "This door is locked. The lock looks worn.")
		}
		return "There is no door next to you."
	case "kick":
		if d.atVault() {
			d.kicks++
			left := math.Ceil(100 * math.Pow(0.97, float64(d.kicks)))
			return fmt.Sprintf("WHAMM! The vault door shudders. Integrity %d%%.", int(max(1, left)))
		}
		return "You kick at empty space."
	default:
		return "Time passes."
	}
	nx, ny := d.x+dx, d.y+dy
	if nx < 0 || ny < 0 || nx >= mapW || ny >= mapH {
		return "Solid rock."
	}
	if i := d.at(nx, ny); i >= 0 {
		if d.rng.Intn(10) < 7 {
			d.monsters[i].hp--
			if d.monsters[i].hp <= 0 {
				d.monsters = append(d.monsters[:i], d.monsters[i+1:]...)
				return "You kill the rat."
			}
			return "You hit the rat."
		}
		return "You miss the rat."
	}
	switch d.tiles[ny][nx] {
	case '.', '#', '>':
		d.x, d.y = nx, ny
		d.look()
		if d.tiles[ny][nx] == '>' {
			return "There is a staircase down here."
		}
		return "OK."
	case '+':
		return "The vault door is closed. You can see stairs through the grille."
	}
	return "Solid rock."
}

func pick(r *RNG, s ...string) string { return s[r.Intn(len(s))] }

// stalk moves the monsters and returns the damage they did.
func (d *descent) stalk() int {
	hurt := 0
	for i := range d.monsters {
		m := &d.monsters[i]
		dist := abs(m.x-d.x) + abs(m.y-d.y)
		if dist == 1 {
			if d.rng.Intn(2) == 0 {
				hurt += 1 + d.rng.Intn(2)
			}
			continue
		}
		if dist > 12 {
			continue
		}
		for _, s := range [2][2]int{{sign(d.x - m.x), 0}, {0, sign(d.y - m.y)}} {
			nx, ny := m.x+s[0], m.y+s[1]
			t := d.tiles[ny][nx]
			if s != [2]int{} && (t == '.' || t == '#') && d.at(nx, ny) < 0 {
				m.x, m.y = nx, ny
				break
			}
		}
	}
	return hurt
}

func (d *descent) Frame() []string {
	out := make([]string, mapH)
	for y := range out {
		row := make([]byte, mapW)
		for x := range row {
			row[x] = ' '
			if d.seen[y][x] {
				row[x] = d.tiles[y][x]
				if d.at(x, y) >= 0 {
					row[x] = 'r'
				}
			}
		}
		if y == d.y {
			row[d.x] = '@'
		}
		out[y] = string(row)
	}
	return out
}

func (d *descent) Share() int { return (d.depth - 1) * 200 }
func (d *descent) Over() bool { return d.over }
func (d *descent) Status() string {
	return fmt.Sprintf("depth %d/%d, hp %d/24, turn %d", d.depth, descentGoal, d.hp, d.turn)
}
