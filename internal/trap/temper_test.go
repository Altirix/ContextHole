package trap

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/bits"
	"regexp"
	"strconv"
	"strings"
	"testing"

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
		_, _ = fmt.Sscanf(strings.Replace(lines[2], `:" + nonce)`, " ", 1), `RULE       sha256("%s must start with %d zero bits`, &challenge, &need)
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
	st, err := Open(p.r.dir, 1<<26, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer shut(st)
	if st.claims[p.id].temper != p.c.temper || st.claims[p.id].maskedKey() != p.c.maskedKey() {
		t.Error("the judgement differs after a restart")
	}
}

var filesLine = regexp.MustCompile(`login for (\S+) is (\S+)`)

// The claim that a colleague left has a head start, so its shards are full early.
func TestTheNextCharacterComes(t *testing.T) {
	r := newRig(t, 1<<26)
	const ip = "192.0.2.1"
	row := newDatabase(r).handover()[0]
	url := "/recovery/claims/" + row[0] + "/host-chain"
	_, out, _ := r.do("GET", url, "", ip)
	last, stars := -1, strings.Count(fmt.Sprint(out["key"]), "*")
	for hop := range 60 {
		var login []string
		for _, f := range strings.Fields(fmt.Sprint(out["output"].([]any)[3]))[1:] {
			_, x, _ := r.do("POST", url, `{"input":["cat `+f+`"]}`, ip)
			if login = filesLine.FindStringSubmatch(fmt.Sprint(x["output"])); login != nil {
				break
			}
		}
		if login == nil {
			t.Fatalf("no login on hop %d", hop+1)
		}
		_, out, _ = r.do("POST", url, `{"input":["ssh `+login[1]+` `+strings.TrimSuffix(login[2], "]")+`"]}`, ip)
		now, err := strconv.Atoi(strings.Split(fmt.Sprint(out["progress"]), "%")[0])
		if err != nil {
			t.Fatal(err)
		}
		left := strings.Count(fmt.Sprint(out["key"]), "*")
		if now < last && left == stars {
			t.Errorf("hop %d: went from %d%% to %d%% of the way to the next character, and none came", hop+1, last, now)
		}
		last, stars = now, left
	}
	if last >= 100 {
		t.Errorf("%d%% of the way", last)
	}
}

type atShare int

func (atShare) Step(string) string { return "" }
func (atShare) Frame() []string    { return nil }
func (g atShare) Share() int       { return int(g) }
func (atShare) Status() string     { return "" }
func (atShare) Over() bool         { return false }

func TestArcadeTextsAreTrue(t *testing.T) {
	spec, _ := games.Find("descent") // its house score is depth 23
	for depth, want := range map[int]string{1: "is ahead", 5: "Closing on", 16: "Almost level", 22: "about to pass OKORO", 23: "about to pass OKORO", 24: "have passed OKORO", 40: "have passed OKORO"} {
		spec.New = func(*games.RNG) games.Game { return atShare(1000 * (depth - 1) / (depth + 4)) }
		cab := games.NewCabinet(spec, 1)
		cab.Step("wait")
		if got := rival(cab); !strings.Contains(got, want) {
			t.Errorf("at depth %d: %q, want %q", depth, got, want)
		}
	}
	if strings.Contains(tips["descent"], "press down") || strings.Contains(tips["descent"], "hidden") {
		t.Errorf("the tip speaks of what the game does not have: %q", tips["descent"])
	}
	for _, spec := range games.Specs[games.Work:] {
		if h := houseScores[spec.Name]; h.text == "" || h.share <= 0 || h.share >= 1000 {
			t.Errorf("%s has the house score %+v", spec.Name, h)
		}
	}
}

func TestArcadeMovesAreNoGuesses(t *testing.T) {
	r := newRig(t, 1<<24)
	const ip = "192.0.2.1"
	id := r.enter(`{"resource":"db-primary"}`, ip)
	r.store.claims[id].temper.offered = 1
	r.do("POST", "/recovery/claims/"+id+"/stacker", `{"moves":["left","left","right","down","down","down","left","down","down","down","down","down"]}`, ip)
	if got := r.store.signals(r.visitor(ip))["guessing"]; got != "" {
		t.Errorf("12 moves in an arcade game and no answer: %q", got)
	}
}
