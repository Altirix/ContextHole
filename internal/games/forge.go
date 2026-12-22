package games

import (
	"crypto/sha256"
	"fmt"
	"math/bits"
)

const (
	forgeGoal  = 40
	forgeStart = 12 // leading zero bits needed for the first seal
	forgeStep  = 2  // extra bits for every further seal
)

// forge asks for hashes with ever more leading zero bits. The rules are honest
// and checking is one hash for us, but the player does the searching: the last
// seal needs 90 bits, which is out of reach for any hardware.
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

func (f *forge) need() int { return forgeStart + forgeStep*f.seals }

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
	return fmt.Sprintf("SEAL %d FORGED. The next one needs %d zero bits.", f.seals, f.need())
}

func (f *forge) Frame() []string {
	return []string{
		fmt.Sprintf("SEALS      %d of %d", f.seals, forgeGoal),
		"CHALLENGE  " + f.challenge,
		fmt.Sprintf("RULE       sha256(\"%s:\" + nonce) must start with %d zero bits", f.challenge, f.need()),
		"NONCE      1 to 24 characters, 0-9 and a-z",
		fmt.Sprintf("NEAREST    %d bits", f.nearest),
	}
}

func (f *forge) Share() int { return 1000 * f.seals / (f.seals + 6) }
func (f *forge) Over() bool { return false }
func (f *forge) Status() string {
	return fmt.Sprintf("seals %d/%d, needs %d bits, tries %d", f.seals, forgeGoal, f.need(), f.tries)
}
