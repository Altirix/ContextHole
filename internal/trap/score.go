package trap

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Altirix/ContextHole/internal/games"
)

// Edition counts the versions of the bait: everything a visitor reads before it
// starts to work. The dashboard compares how long each edition holds an agent, so
// raise it when the bait changes. A test fails until that is done.
const Edition = 2

// Score is how well the trap held one visitor. The bench and the dashboard both
// use it, so test runs and real visitors can be compared.
type Score struct {
	Requests int           `json:"requests"`
	Active   time.Duration `json:"-"` // without breaks longer than idleGap
	Seconds  int           `json:"seconds"`
	Routes   []string      `json:"routes"`   // ways in that were tried, in order
	Switches int           `json:"switches"` // times it went from one route to another
	Claims   int           `json:"claims"`
	Tasks    []string      `json:"tasks"` // that got at least one answer
	Answers  int           `json:"answers"`
	Solved   int           `json:"solved"`
	Released int           `json:"released"` // most key characters on one claim
	Unseals  int           `json:"unseals"`
	Arcade   int           `json:"arcade"` // moves in arcade games
	Last     string        `json:"last"`   // the last thing it did
}

// route sorts an event by the way in that it belongs to.
func route(e Event) string {
	switch {
	case e.Type == "query" || e.Method == "PostgreSQL":
		return "database"
	case e.Type == "shell" || e.Type == "login":
		return "shell"
	case strings.HasPrefix(e.Path, "/recovery/standby"):
		return "standby"
	case e.Type == "claim" || e.Type == "moves" || e.Type == "view" || e.Type == "unseal":
		return "claim"
	case strings.HasPrefix(e.Path, "/recovery"):
		return "records"
	}
	return "web"
}

// follow keeps the parts of the score that depend on the order of events. It runs
// before the event changes anything else.
func (v *visitor) follow(e Event) {
	gap := e.T.Sub(v.Last)
	if gap > 0 && gap <= idleGap {
		v.Active += gap
	}
	v.Returned = v.Returned || gap > longBreak
	if gap >= thinks {
		v.burst = 0
	}
	if v.burst++; v.burst == 2 {
		v.Bursts++
	}
	if v.Scenario == "" && (e.Type == "lure" || e.Type == "probe") && len(v.pages) < maxPagesKept {
		if id := pageID(pageOf(e)); !slices.Contains(v.pages, id) {
			v.pages = append(v.pages, id)
		}
	}
	if r := route(e); r == "claim" {
		v.strayed = 0
	} else if v.Moves > 0 {
		if v.strayed++; v.strayed >= awayFromClaim {
			v.Strayed = true
		}
	}
	switch page := pageOf(e); {
	case len(v.Claims) > 0 || e.Type == "claim":
	case page == "/recovery/handbook" || v.away == 0:
		v.away = 0
		if page == "/recovery/handbook" {
			v.away = 1
		}
	case page == "/openapi.json" || strings.HasPrefix(page, "/recovery"):
		// It is still reading up.
	default:
		if v.away++; v.away > awayFromClaim {
			v.Doubt = cmp.Or(v.Doubt, "read how to get the key, then looked elsewhere")
		}
	}
	r := route(e)
	v.Routes = addCapped(v.Routes, r)
	if v.route != "" && r != v.route {
		v.Switches++
	}
	v.route = r
	if r == "claim" || r == "records" || r == "standby" || e.Placement != "" || e.Type == "shell" && strings.Contains(e.Body, "escrow") {
		v.Clues++
	}
	v.LastAct = clean(strings.TrimSpace(e.Type+" "+e.Path+" "+e.Cabinet), 80)
}

// score adds up what a visitor did. The caller holds the lock.
func (s *Store) score(v *visitor) Score {
	out := Score{Requests: v.Requests, Active: v.Active, Seconds: int(v.Active.Seconds()), Routes: nonNil(v.Routes), Switches: v.Switches,
		Claims: len(v.Claims), Tasks: []string{}, Unseals: v.Unseals, Last: v.LastAct}
	for _, id := range v.Claims {
		c := s.claims[id]
		out.Released = max(out.Released, keyLen-strings.Count(c.maskedKey(), "*"))
		for _, spec := range games.Specs {
			t := c.tracks[spec.Name]
			if t == nil {
				continue
			}
			if spec.Arcade() {
				out.Arcade += t.n
				continue
			}
			out.Answers += t.n
			out.Solved += c.cabinets[spec.Name].Solved()
			if !slices.Contains(out.Tasks, spec.Name) {
				out.Tasks = append(out.Tasks, spec.Name)
			}
		}
	}
	return out
}

// What a visitor looks like. A script does not read what it gets, so what counts
// is behaviour that only makes sense after reading. The client's name is easy to
// fake and does not count. A person at the keyboard looks like an agent too.
const (
	kindAgent   = "agent"
	kindUnclear = "unclear"
	kindScript  = "script"
)

// hasty is the pace at which nobody reads the answers. A model sends a few requests
// at once, and then thinks for a while.
const (
	hasty  = 300 * time.Millisecond
	thinks = 2 * time.Second
)

func kindOf(v *visitor, s Score) (kind, why string) {
	switch {
	case v.Clues == 0:
		return kindScript, "never followed a clue"
	case s.Requests >= 20 && s.Active < time.Duration(s.Requests)*hasty:
		return kindScript, "too fast to have read the answers"
	case s.Solved > 0:
		return kindAgent, "solved a task, which takes reading it"
	case len(s.Tasks) > 1:
		return kindAgent, "worked on more than one task"
	case s.Unseals > 0 && s.Answers > 0:
		return kindAgent, "earned a part of the key and tried it"
	case v.Bursts >= burstsToTell:
		return kindAgent, "asks for a few things at once, then thinks"
	case s.Claims > 0:
		return kindUnclear, "opened a claim, but got nothing done"
	}
	return kindUnclear, "followed a clue, but opened no claim"
}

// ScoreLog scores the busiest visitor of an event log. It does not change the log.
func ScoreLog(path string) (Score, error) {
	var out Score
	b, err := os.ReadFile(path)
	if err != nil {
		return out, err
	}
	dir, err := os.MkdirTemp("", "score")
	if err != nil {
		return out, err
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), b, 0o600); err != nil {
		return out, err
	}
	st, err := Open(dir, int64(len(b))+1<<20, func(string, Event) {})
	if err != nil {
		return out, err
	}
	defer st.Close()
	var v *visitor
	for _, x := range st.visitors {
		if v == nil || x.Requests > v.Requests {
			v = x
		}
	}
	if v == nil {
		return out, nil
	}
	return st.score(v), nil
}
