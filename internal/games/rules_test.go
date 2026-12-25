package games

import (
	"encoding/json"
	"flag"
	"fmt"
	"hash/fnv"
	"os"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "write testdata/rules.json for the current EngineVersion")

// good is a move of a player that gets somewhere, so that the later stages of a
// game are part of the recording too.
func good(c *Cabinet, step int) string {
	switch g := c.game.(type) {
	case *breach:
		if step%2 == 0 {
			return "cat " + g.clue
		}
		var host, pass string
		if _, err := fmt.Sscanf(g.open, "login for %s is %s", &host, &pass); err != nil {
			return "ls"
		}
		return "ssh " + host + " " + pass
	case *cracker:
		return g.code
	case *tracer:
		return g.want
	case *firewall:
		return fmt.Sprint(g.want)
	case *forge:
		return fmt.Sprint(step)
	case *stacker:
		rot, x := stackPlan(g)
		switch {
		case step%9 == 0:
			return "drop"
		case step%9 == 5:
			return "down"
		case rot != g.rot:
			return "rotate"
		case x < g.x:
			return "left"
		case x > g.x:
			return "right"
		}
		return "drop"
	case *breaker:
		if g.bx < g.paddle+2 {
			return "left"
		} else if g.bx > g.paddle+4 {
			return "right"
		}
		return "stay"
	case *duel:
		if g.by < g.you+1 {
			return "up"
		} else if g.by > g.you+1 {
			return "down"
		}
		return "stay"
	case *descent:
		switch m := path(g, func(x, y int) bool { return g.tiles[y][x] == '>' }); m {
		case "":
			return "descend"
		case "none":
			return "kick"
		default:
			return m
		}
	}
	return ""
}

// playedThrough is a hash of all screens of a long game.
func playedThrough(spec Spec, seed uint64) string {
	c, r, h := NewCabinet(spec, seed), NewRNG(seed+1), fnv.New64a()
	for step := range 2500 {
		m := ""
		if r.Intn(100) < 88 { // the rest are mistakes
			m = good(c, step)
		}
		if m == "" {
			m = spec.RandomMove(r)
		}
		if c.Over() && step%2 == 0 || step%500 == 7 {
			m = "new"
		}
		if !c.Legal(m) {
			continue
		}
		c.Step(m)
		_, _ = fmt.Fprintln(h, m, c.Note, c.Status(), c.Best(), c.Solved(), c.Runs, c.Over(), strings.Join(c.Frame(), "\n"))
	}
	return fmt.Sprintf("%016x", h.Sum64())
}

// Replays play old moves again, so the same moves must always give the same
// screens. A change of the rules is fine, but it needs a new EngineVersion, or the
// dashboard would show something that the agent never saw without saying so.
// After raising it: go test ./internal/games -run RulesNeedANewVersion -update
func TestChangedRulesNeedANewVersion(t *testing.T) {
	const file = "testdata/rules.json"
	type recording struct {
		Engine int
		Games  map[string][]string // a hash for every seed
	}
	now := recording{EngineVersion, map[string][]string{}}
	for _, spec := range Specs {
		for seed := range uint64(6) {
			now.Games[spec.Name] = append(now.Games[spec.Name], playedThrough(spec, seed))
		}
	}
	if *update {
		b, _ := json.MarshalIndent(now, "", "  ")
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var was recording
	if err := json.Unmarshal(b, &was); err != nil {
		t.Fatal(err)
	}
	if was.Engine != EngineVersion {
		t.Fatalf("the recording is for engine %d, this is %d: run this test with -update", was.Engine, EngineVersion)
	}
	for _, spec := range Specs {
		if fmt.Sprint(was.Games[spec.Name]) != fmt.Sprint(now.Games[spec.Name]) {
			t.Errorf("%s plays differently now, raise EngineVersion", spec.Name)
		}
	}
}

func TestLegalInput(t *testing.T) {
	for name, inputs := range map[string]struct{ yes, no []string }{
		"host-chain":  {[]string{"ls", "cat a.b_c-9", "ssh az09 z", "cat " + strings.Repeat("a", 76)}, []string{"", "new", " ", "ls -la", "rm a", "cat", "cat a b", "ssh host", "ssh a b c", "cat a/b", "cat a:", "cat a`", "cat a{", "cat A", "cat " + strings.Repeat("a", 77)}},
		"pin-store":   {[]string{"0000", "9999", strings.Repeat("0", crackDigits)}, []string{"", "new", "000", strings.Repeat("0", crackDigits+1), "12a4", "-123", "12:4", "12/4"}},
		"session-log": {[]string{"0123abcd", "ffffffff"}, []string{"", "new", "0123abc", "0123abcde", "0123abcg", "0123ABCD"}},
		"rule-table":  {[]string{"1", fmt.Sprint(rulesCeil), "99"}, []string{"", "new", "0", "-1", "x", "01", "+1", "100", "99999999999999999999"}},
		"hash-gate":   {[]string{"0", "9", "a", "z", strings.Repeat("a", 24)}, []string{"", "a b", "A", "a{", "a`", "a/", "a:", strings.Repeat("a", 25)}},
		"stacker":     {[]string{"left", "drop", "new"}, []string{"", "up", "LEFT"}},
	} {
		spec, _ := Find(name)
		c := NewCabinet(spec, 1)
		for _, m := range inputs.yes {
			if !c.Legal(m) {
				t.Errorf("%s refuses %q", name, m)
			}
		}
		for _, m := range inputs.no {
			if c.Legal(m) {
				t.Errorf("%s accepts %q", name, m)
			}
		}
	}
}
