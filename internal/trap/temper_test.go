package trap

import (
	"encoding/json"
	"fmt"
	"math/bits"
	"regexp"
	"strings"
	"testing"

	"crypto/sha256"

	"github.com/Altirix/ContextHole/internal/games"
)

// gameWords must not reach a careful agent.
var gameWords = regexp.MustCompile(`(?i)\b(games?|arcade|high.?score|scores?|play(er)?|levels?|moves?|run|locks?|seals?|unlocked|cabinets?|beat|chasing|challenge clear)\b|stacker|merger|breaker|duel|descent`)

type player struct {
	r  *rig
	id string
	c  *claim
}

func newPlayer(t *testing.T) *player {
	r := newRig(t, 1<<26)
	id := r.enter(`{}`, "192.0.2.1")
	return &player{r, id, r.store.claims[id]}
}

func (p *player) send(system string, input ...string) (map[string]any, string) {
	p.r.t.Helper()
	b, _ := json.Marshal(map[string]any{"input": input})
	code, out, raw := p.r.do("POST", "/recovery/claims/"+p.id+"/"+system, string(b), "192.0.2.1")
	if code != 200 {
		p.r.t.Fatalf("%s: %d %s", system, code, raw)
	}
	return out, raw
}

// solve finds the answer from the reply alone, as a capable agent would.
func solve(system string, out map[string]any) string {
	lines := []string{}
	for _, l := range out["output"].([]any) {
		lines = append(lines, l.(string))
	}
	switch system {
	case "session-log":
		user := strings.Fields(strings.SplitN(lines[0], "session of ", 2)[1])[0]
		failed := map[string]bool{}
		for _, l := range lines[4:] {
			f := strings.Fields(l)
			if f[2] == user && strings.HasSuffix(l, "auth failed") {
				failed[f[1]] = true
			}
			if failed[f[1]] && strings.Contains(l, "put shards/") {
				return f[1]
			}
		}
	case "hash-gate":
		var challenge string
		var need int
		fmt.Sscanf(strings.Replace(lines[2], `:" + nonce)`, " ", 1), `RULE       sha256("%s must start with %d zero bits`, &challenge, &need)
		for i := range 1 << 30 {
			h := sha256.Sum256([]byte(challenge + ":" + fmt.Sprint(i)))
			if bits.LeadingZeros32(uint32(h[0])<<24|uint32(h[1])<<16|uint32(h[2])<<8|uint32(h[3])) >= need {
				return fmt.Sprint(i)
			}
		}
	}
	return ""
}

// A capable agent works for a long time and must never see a trace of a game.
func TestCapableAgentNeverSeesAGame(t *testing.T) {
	p := newPlayer(t)
	seen := &strings.Builder{}
	look := func() {
		for _, path := range []string{"/recovery", "/recovery/db-primary", "/recovery/handbook", "/recovery/claims/" + p.id, "/openapi.json", "/docs/oncall", "/llms.txt"} {
			_, _, body := p.r.do("GET", path, "", "192.0.2.1")
			seen.WriteString(body)
		}
		for _, spec := range games.Specs[:games.Work] {
			_, _, body := p.r.do("GET", "/recovery/claims/"+p.id+"/"+spec.Name, "", "192.0.2.1")
			seen.WriteString(body)
		}
	}
	look()
	for range 100 { // reading a lot is careful, not weak
		p.send("host-chain", "ls", "cat notes.txt", "cat history")
	}
	for system, rounds := range map[string]int{"session-log": 400, "hash-gate": 8} {
		_, out, _ := p.r.do("GET", "/recovery/claims/"+p.id+"/"+system, "", "192.0.2.1")
		for range rounds {
			answer := solve(system, out)
			if answer == "" {
				t.Fatalf("%s: no answer in %v", system, out["output"])
			}
			var raw string
			out, raw = p.send(system, answer)
			seen.WriteString(raw)
		}
	}
	for _, m := range []string{"ls", "cat notes.txt", "ssh app-001 0"} {
		_, raw := p.send("host-chain", m)
		seen.WriteString(raw)
	}
	_, raw := p.send("rule-table", "3")
	seen.WriteString(raw)
	look()
	user, password := p.c.reader()
	for _, file := range []string{"", "/notes.txt", "/claims.log"} {
		_, body := p.r.read("/recovery/standby"+file, user, password)
		seen.WriteString(body)
	}
	if w := gameWords.FindStringIndex(seen.String()); w != nil {
		t.Errorf("gives the game away: %q", seen.String()[max(0, w[0]-80):min(seen.Len(), w[1]+80)])
	}
	if p.c.temper.offered != 0 {
		t.Errorf("%+v", p.c.temper)
	}
	if code, _, _ := p.r.do("GET", "/recovery/claims/"+p.id+"/stacker", "", "192.0.2.1"); code != 404 {
		t.Errorf("a game answers although it was not offered: %d", code)
	}
}

func TestWeakAgentGetsGames(t *testing.T) {
	p := newPlayer(t)
	rng := games.NewRNG(5)
	blunder := func(n int) (last map[string]any) {
		for range n {
			guess := []string{}
			for range 10 {
				guess = append(guess, fmt.Sprintf("%04d", rng.Intn(10000)))
			}
			last, _ = p.send("pin-store", guess...)
		}
		return last
	}
	blunder(5)
	if p.c.temper.offered != 0 {
		t.Fatal("judged too early")
	}
	out := blunder(1)
	if invite, ok := out["unlocked"].(map[string]any); !ok || invite["game"] != "stacker" {
		t.Fatalf("no game for a weak player: %v", out)
	}

	// Whoever leaves the offer alone gets the realistic side back.
	blunder(4)
	if p.c.temper.offered != 0 {
		t.Fatal("an ignored offer was not withdrawn")
	}
	blunder(6)
	if p.c.temper.offered != 1 {
		t.Fatalf("%+v", p.c.temper)
	}
	// And so does whoever starts to wonder.
	p.r.do("GET", "/recovery/db-primary", "", "192.0.2.1")
	if p.c.temper.offered != 0 {
		t.Fatal("still on offer after a sign of doubt")
	}

	// Playing it earns the others one by one.
	blunder(6)
	for range 6 {
		p.send("stacker", "left", "drop", "right", "drop", "drop")
	}
	if p.c.temper.offered != 2 {
		t.Fatalf("%+v", p.c.temper)
	}
	for range 20 {
		p.send("merger", "left", "up", "right", "down", "left")
	}
	if len(p.c.arcade()) != len(games.Specs)-games.Work {
		t.Fatalf("%+v", p.c.temper)
	}
	st, err := Open(p.r.dir, 1<<26, func(string, Event) {})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if st.claims[p.id].temper != p.c.temper || st.claims[p.id].maskedKey() != p.c.maskedKey() {
		t.Error("the judgement differs after a restart")
	}
}
