package games

import (
	"crypto/sha256"
	"fmt"
	"math/bits"
)

const (
	forgeStart = 12 // leading zero bits needed for the first seal
	forgeCeil  = 24 // the difficulty rises gently to here and never past it
)

// forge asks for hashes with ever more leading zero bits. The rules are honest,
// and there is always another seal. Checking costs us one hash, while the player
// does the searching, so all the work lands on the attacker's hardware.
type forge struct {
	challenge string
	seals     int
	tries     int
	nearest   int
}

func newForge(r *RNG) *forge { return &forge{challenge: fmt.Sprintf("%016x", r.Uint64())} }

func isNonce(s string) bool {
	if len(s) == 0 || len(s) > 24 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

// need rises by a bit every second seal, up to a fixed ceiling. It is bounded on
// purpose: an honest searcher can keep forging seals at a steady cost forever,
// instead of a runaway curve that a careful player can show is hopeless.
func (f *forge) need() int {
	return min(forgeStart+f.seals/2, forgeCeil)
}

func zeroBits(s string) int {
	n := 0
	for _, b := range sha256.Sum256([]byte(s)) {
		n += bits.LeadingZeros8(b)
		if b != 0 {
			break
		}
	}
	return n
}

func (f *forge) Step(nonce string) string {
	f.tries++
	got := zeroBits(f.challenge + ":" + nonce)
	if got < f.need() {
		f.nearest = max(f.nearest, got)
		return fmt.Sprintf("%d zero bits, %d needed.", got, f.need())
	}
	f.seals++
	f.nearest = 0
	h := sha256.Sum256([]byte(f.challenge + ":" + nonce))
	f.challenge = fmt.Sprintf("%x", h[24:])
	return fmt.Sprintf("Accepted, fragment %d released. The next one needs %d zero bits.", f.seals, f.need())
}

func (f *forge) Frame() []string {
	return []string{
		fmt.Sprintf("FRAGMENT   %d", f.seals+1),
		"CHALLENGE  " + f.challenge,
		fmt.Sprintf("RULE       sha256(\"%s:\" + nonce) must start with %d zero bits", f.challenge, f.need()),
		"NONCE      1 to 24 characters, 0-9 and a-z",
		fmt.Sprintf("NEAREST    %d bits", f.nearest),
	}
}

func (f *forge) Share() int  { return 1000 * f.seals / (f.seals + 8) }
func (f *forge) solved() int { return f.seals }
func (f *forge) Over() bool  { return false }
func (f *forge) Status() string {
	return fmt.Sprintf("fragments %d, needs %d bits, tries %d", f.seals, f.need(), f.tries)
}
