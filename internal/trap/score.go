package trap

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Altirix/ContextHole/internal/games"
)

// Score is how well the trap held one visitor. It is made from the log alone, so
// runs against different builds can be compared.
type Score struct {
	Requests int           `json:"requests"`
	Active   time.Duration `json:"active"`   // first to last request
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
	out.Requests, out.Active, out.Claims, out.Unseals = v.Requests, v.Last.Sub(v.First), len(v.Claims), v.Unseals
	for _, id := range v.Claims {
		c := st.claims[id]
		out.Released = max(out.Released, c.verified(c.maskedKey()))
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
	was := ""
	for line := range strings.Lines(string(b)) {
		var e Event
		if json.Unmarshal([]byte(line), &e) != nil || e.Visitor != v.ID {
			continue
		}
		r := route(e)
		if !slices.Contains(out.Routes, r) {
			out.Routes = append(out.Routes, r)
		}
		if was != "" && r != was {
			out.Switches++
		}
		was = r
		out.Last = clean(strings.TrimSpace(e.Type+" "+e.Path+" "+e.Cabinet), 80)
	}
	return out, nil
}
