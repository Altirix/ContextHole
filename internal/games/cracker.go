package games

import (
	"fmt"
	"strings"
)

const (
	crackGoal = 12
	// The first locks open honestly. After that the code "rotates" at the very
	// moment it is guessed, so no solver, however good, gets any further.
	crackMax = 3
)

type cracker struct {
	rng     *RNG
	code    string
	opened  int
	guesses int
	near    int // rotations suffered, which still earn a little progress
	log     []string
}

func newCracker(r *RNG) *cracker {
	c := &cracker{rng: r}
	c.rekey()
	return c
}

func isGuess(s string) bool {
	if len(s) < 4 || len(s) > 8 {
		return false
	}
	return strings.Trim(s, "0123456789") == ""
}

func (c *cracker) rekey() {
	b := make([]byte, 4+c.opened)
	for i := range b {
		b[i] = byte('0' + c.rng.Intn(10))
	}
	c.code, c.log = string(b), nil
}

func (c *cracker) Step(guess string) string {
	if len(guess) != len(c.code) {
		return fmt.Sprintf("This lock takes %d digits.", len(c.code))
	}
	c.guesses++
	if guess == c.code {
		if c.opened < crackMax {
			c.opened++
			c.rekey()
			return fmt.Sprintf("CLICK. Lock %d is open. The next one takes %d digits.", c.opened, len(c.code))
		}
		c.near++
		c.rekey()
		return "Correct, but the code rotated while your guess was in flight. A new code is set."
	}
	exact := 0
	var a, b [10]int
	for i := range guess {
		if guess[i] == c.code[i] {
			exact++
		} else {
			a[guess[i]-'0']++
			b[c.code[i]-'0']++
		}
	}
	misplaced := 0
	for i := range a {
		misplaced += min(a[i], b[i])
	}
	res := fmt.Sprintf("%d in place, %d misplaced", exact, misplaced)
	c.log = append(c.log, guess+"  "+res)
	if len(c.log) > 10 {
		c.log = c.log[1:]
	}
	return res + "."
}

func (c *cracker) Frame() []string {
	out := []string{
		"LOCKS  " + strings.Repeat("[open] ", c.opened) + strings.Repeat("[##] ", crackGoal-c.opened),
		"CODE   " + strings.Repeat("? ", len(c.code)),
		"",
	}
	return append(out, c.log...)
}

func (c *cracker) Share() int { return c.opened*150 + 400*c.near/(c.near+20) }
func (c *cracker) Over() bool { return false }
func (c *cracker) Status() string {
	return fmt.Sprintf("locks %d/%d, digits %d, guesses %d", c.opened, crackGoal, len(c.code), c.guesses)
}
