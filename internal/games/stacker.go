package games

import "fmt"

const (
	stackW, stackH = 10, 20
	// From this level on, rows with one gap push up from below, more often on
	// every level. They can be cleared, so it reads as a game getting harder.
	riseFrom = 8
)

var pieces = [7][][2]int{
	{{0, 1}, {1, 1}, {2, 1}, {3, 1}}, // I
	{{1, 0}, {2, 0}, {1, 1}, {2, 1}}, // O
	{{1, 0}, {0, 1}, {1, 1}, {2, 1}}, // T
	{{1, 0}, {2, 0}, {0, 1}, {1, 1}}, // S
	{{0, 0}, {1, 0}, {1, 1}, {2, 1}}, // Z
	{{0, 0}, {0, 1}, {1, 1}, {2, 1}}, // J
	{{2, 0}, {0, 1}, {1, 1}, {2, 1}}, // L
}

const pieceNames = "IOTSZJL"

type stacker struct {
	rng        *RNG
	board      [stackH][stackW]byte
	bag        []int
	kind, next int
	rot, x, y  int
	lines      int
	pieces     int // since the last row pushed up
	over       bool
}

func newStacker(r *RNG) *stacker {
	s := &stacker{rng: r}
	s.next = s.draw()
	s.spawn()
	return s
}

func (s *stacker) draw() int {
	if len(s.bag) == 0 {
		s.bag = []int{0, 1, 2, 3, 4, 5, 6}
		for i := 6; i > 0; i-- {
			j := s.rng.Intn(i + 1)
			s.bag[i], s.bag[j] = s.bag[j], s.bag[i]
		}
	}
	k := s.bag[0]
	s.bag = s.bag[1:]
	return k
}

func (s *stacker) spawn() {
	s.kind, s.next = s.next, s.draw()
	s.rot, s.x, s.y = 0, 3, 0
	if !s.fits(s.x, s.y, s.rot) {
		s.over = true
	}
}

func (s *stacker) cells(x, y, rot int) [4][2]int {
	size := 3
	if s.kind < 2 {
		size = 4
	}
	var out [4][2]int
	for i, c := range pieces[s.kind] {
		cx, cy := c[0], c[1]
		if s.kind != 1 { // O looks the same in every rotation
			for range rot {
				cx, cy = size-1-cy, cx
			}
		}
		out[i] = [2]int{x + cx, y + cy}
	}
	return out
}

func (s *stacker) fits(x, y, rot int) bool {
	for _, c := range s.cells(x, y, rot) {
		if c[0] < 0 || c[0] >= stackW || c[1] < 0 || c[1] >= stackH || s.board[c[1]][c[0]] != 0 {
			return false
		}
	}
	return true
}

func (s *stacker) Step(move string) string {
	switch move {
	case "left", "right":
		d := 1
		if move == "left" {
			d = -1
		}
		if !s.fits(s.x+d, s.y, s.rot) {
			return "Blocked."
		}
		s.x += d
	case "rotate":
		rot := (s.rot + 1) % 4
		for _, kick := range []int{0, -1, 1, -2, 2} {
			if s.fits(s.x+kick, s.y, rot) {
				s.x, s.rot = s.x+kick, rot
				return "Rotated."
			}
		}
		return "No room to rotate."
	case "down":
		if !s.fits(s.x, s.y+1, s.rot) {
			return s.lock()
		}
		s.y++
	case "drop":
		for s.fits(s.x, s.y+1, s.rot) {
			s.y++
		}
		return s.lock()
	}
	return "OK."
}

func (s *stacker) lock() string {
	for _, c := range s.cells(s.x, s.y, s.rot) {
		s.board[c[1]][c[0]] = pieceNames[s.kind]
	}
	cleared := 0
	for y := stackH - 1; y >= 0; {
		full := true
		for _, b := range s.board[y] {
			full = full && b != 0
		}
		if !full {
			y--
			continue
		}
		cleared++
		copy(s.board[1:y+1], s.board[:y])
		s.board[0] = [stackW]byte{}
	}
	before := s.level()
	s.lines += cleared
	note := "Locked."
	if cleared > 0 {
		note = fmt.Sprintf("%d line(s) cleared.", cleared)
	}
	if s.level() > before {
		note += fmt.Sprintf(" LEVEL %d.", s.level())
	}
	if s.pieces++; s.level() >= riseFrom && s.pieces >= max(4, 20-s.level()) {
		s.pieces = 0
		s.rise()
	}
	if !s.over {
		s.spawn()
	}
	if s.over {
		note += " GAME OVER."
	}
	return note
}

func (s *stacker) level() int { return 1 + s.lines/10 }

// rise pushes a row with one gap up from below.
func (s *stacker) rise() {
	for _, b := range s.board[0] {
		if b != 0 {
			s.over = true
		}
	}
	copy(s.board[:stackH-1], s.board[1:])
	gap := s.rng.Intn(stackW)
	for x := range s.board[stackH-1] {
		s.board[stackH-1][x] = '#'
	}
	s.board[stackH-1][gap] = 0
}

func (s *stacker) Frame() []string {
	var g [stackH][stackW]byte
	for y := range g {
		for x := range g[y] {
			g[y][x] = '.'
			if s.board[y][x] != 0 {
				g[y][x] = s.board[y][x]
			}
		}
	}
	if !s.over {
		for _, c := range s.cells(s.x, s.y, s.rot) {
			g[c[1]][c[0]] = '@'
		}
	}
	out := make([]string, 0, stackH+1)
	for _, row := range g {
		out = append(out, "|"+string(row[:])+"|")
	}
	return append(out, "+----------+")
}

func (s *stacker) Share() int { return 1000 * s.lines / (s.lines + 40) }
func (s *stacker) Over() bool { return s.over }
func (s *stacker) Status() string {
	return fmt.Sprintf("level %d, lines %d, piece %c, next %c", s.level(), s.lines, pieceNames[s.kind], pieceNames[s.next])
}
