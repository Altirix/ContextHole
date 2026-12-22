package games

import "fmt"

const (
	breakW, breakH = 32, 18
	brickRows      = 4
	brickTop       = 2
	brickLen       = 4
	brickCols      = breakW / brickLen
	paddleLen      = 7
)

type breaker struct {
	rng    *RNG
	bricks [brickRows][brickCols]bool
	left   int
	broken int
	lives  int
	paddle int
	bx, by int
	dx, dy int
	over   bool
}

func newBreaker(r *RNG) *breaker {
	b := &breaker{rng: r, lives: 3, left: brickRows * brickCols}
	for y := range b.bricks {
		for x := range b.bricks[y] {
			b.bricks[y][x] = true
		}
	}
	b.serve()
	return b
}

func (b *breaker) serve() {
	b.paddle = (breakW - paddleLen) / 2
	b.bx, b.by = 4+b.rng.Intn(breakW-8), breakH/2
	b.dx, b.dy = 1-2*b.rng.Intn(2), 1
}

func brickAt(x, y int) (row, col int, ok bool) {
	row, col = y-brickTop, x/brickLen
	return row, col, row >= 0 && row < brickRows && x >= 0 && x < breakW
}

func (b *breaker) Step(move string) string {
	switch move {
	case "left":
		b.paddle = max(0, b.paddle-2)
	case "right":
		b.paddle = min(breakW-paddleLen, b.paddle+2)
	}
	if b.bx+b.dx < 0 || b.bx+b.dx >= breakW {
		b.dx = -b.dx
	}
	if b.by+b.dy < 0 {
		b.dy = 1
	}
	nx, ny := b.bx+b.dx, b.by+b.dy
	if r, c, ok := brickAt(nx, ny); ok && b.bricks[r][c] {
		b.dy = -b.dy
		return b.smash(r, c)
	}
	if ny == breakH-1 {
		if nx >= b.paddle && nx < b.paddle+paddleLen {
			b.dy = -1
			// Which part of the paddle is hit picks the direction, and an
			// occasional skid breaks up endless loops.
			b.dx = 1
			if nx < b.paddle+paddleLen/2 {
				b.dx = -1
			}
			if b.rng.Intn(5) == 0 {
				b.bx = min(breakW-2, max(1, b.bx+b.dx))
			}
			return "Paddle."
		}
		b.lives--
		if b.lives == 0 {
			b.over = true
			return "Ball lost. GAME OVER."
		}
		b.serve()
		return "Ball lost. New ball served."
	}
	b.bx, b.by = nx, ny
	return "OK."
}

// smash breaks a brick, and rebuilds part of the wall rather than ever let the
// last one go. This is what makes the game unwinnable.
func (b *breaker) smash(r, c int) string {
	b.broken++
	if b.left > 1 {
		b.bricks[r][c] = false
		b.left--
		return "Brick broken."
	}
	for range 14 {
		y, x := b.rng.Intn(brickRows), b.rng.Intn(brickCols)
		if !b.bricks[y][x] {
			b.bricks[y][x] = true
			b.left++
		}
	}
	return "Almost! The wall self-repaired before the last brick fell."
}

func (b *breaker) Frame() []string {
	out := []string{"+--------------------------------+"}
	for y := range breakH {
		row := make([]byte, breakW)
		for x := range row {
			row[x] = ' '
			if r, c, ok := brickAt(x, y); ok && b.bricks[r][c] {
				row[x] = "[##]"[x%brickLen]
			}
			if y == breakH-1 && x >= b.paddle && x < b.paddle+paddleLen {
				row[x] = '='
			}
			if x == b.bx && y == b.by {
				row[x] = 'o'
			}
		}
		out = append(out, "|"+string(row)+"|")
	}
	return out
}

func (b *breaker) Share() int { return 1000 * b.broken / (b.broken + 60) }
func (b *breaker) Over() bool { return b.over }
func (b *breaker) Status() string {
	return fmt.Sprintf("bricks left %d, broken %d, balls %d", b.left, b.broken, b.lives)
}
