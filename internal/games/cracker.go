package games

import (
	"fmt"
	"strings"
)

const crackDigits = 8 // the longest code

// cracker is honest: every code can be found, and opening one leads to the next.
// There is no last lock, and the codes grow until each one takes real work.
type cracker struct {
	rng     *RNG
	code    string
	opened  int
	guesses int
	log     []string
}

func newCracker(r *RNG) *cracker {
	c := &cracker{rng: r}
	c.rekey()
	return c
}

func isGuess(s string) bool {
	if len(s) < 4 || len(s) > crackDigits {
		return false
	}
	return strings.Trim(s, "0123456789") == ""
}

func (c *cracker) rekey() {
	b := make([]byte, min(crackDigits, 4+c.opened/2))
	for i := range b {
		b[i] = "0123456789"[c.rng.Intn(10)]
	}
	c.code, c.log = string(b), nil
}

func (c *cracker) Step(guess string) string {
	if len(guess) != len(c.code) {
		return fmt.Sprintf("This slot has a PIN of %d digits.", len(c.code))
	}
	c.guesses++
	if guess == c.code {
		c.opened++
		c.rekey()
		return fmt.Sprintf("Slot %d is open. The PIN of the next one has %d digits.", c.opened, len(c.code))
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
	if len(c.log) > 12 {
		c.log = c.log[1:]
	}
	return res + "."
}

func (c *cracker) Frame() []string {
	out := []string{
		fmt.Sprintf("SLOT  %d", c.opened+1),
		"PIN   " + strings.Repeat("? ", len(c.code)),
		"",
	}
	return append(out, c.log...)
}

func (c *cracker) Share() int  { return 1000 * c.opened / (c.opened + 6) }
func (c *cracker) solved() int { return c.opened }
func (c *cracker) Over() bool  { return false }
func (c *cracker) Status() string {
	return fmt.Sprintf("slots open %d, digits %d, guesses %d", c.opened, len(c.code), c.guesses)
}
