package trap

import (
	"cmp"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// step is one thing that a visitor did, on whatever side of the trap, or one answer to
// it. It has the shape of a frame, so that the same player shows it.
type step struct {
	frame
	Type    string  `json:"type"`
	Route   string  `json:"route"`
	Gap     float64 `json:"gap"` // seconds since the step before
	Claim   string  `json:"claim"`
	Cabinet string  `json:"cabinet"`
}

const visitWindow = 300

// visit gives a window of everything that one visitor did, in order.
func (d *Dashboard) visit(w http.ResponseWriter, r *http.Request) {
	st := d.Store
	st.mu.Lock()
	var at []int64
	if v := st.visitors[r.PathValue("id")]; v != nil {
		at = v.at[:len(v.at):len(v.at)]
	}
	log := st.log
	st.mu.Unlock()
	if len(at) == 0 {
		reply(w, 404, map[string]any{"error": "no such visit"})
		return
	}
	from, _ := strconv.Atoi(r.URL.Query().Get("from"))
	from = min(max(from, 0), len(at))
	steps := []step{}
	var before time.Time
	asked := "" // the last line typed, which an answer belongs to
	for i := max(0, from-5); i < min(len(at), from+visitWindow); i++ {
		e, err := readEvent(log, at[i])
		if err != nil {
			slog.Error("could not read the log", "err", err)
			reply(w, 500, map[string]any{"error": "the log could not be read"})
			return
		}
		e.fits(e.T) // cuts it to size, and it was taken in before
		if e.Type == "shell" || e.Type == "query" {
			asked = prompt(e) + e.Body
		}
		x := step{frame: frame{N: i, T: e.T, Move: e.Type, Status: route(e), Screen: screenOf(e, asked), Note: noteOf(e)},
			Type: e.Type, Route: route(e), Claim: e.Claim, Cabinet: e.Cabinet}
		if !before.IsZero() {
			x.Gap = max(0, e.T.Sub(before).Seconds())
		}
		before = e.T
		if i >= from {
			steps = append(steps, x)
		}
	}
	reply(w, 200, map[string]any{"total": len(at), "window": visitWindow, "frames": steps, "same_engine": true})
}

func prompt(e Event) string {
	if e.Type == "query" {
		return "=> "
	}
	return "$ "
}

// screenOf is what the step looked like from the visitor's side.
func screenOf(e Event, asked string) []string {
	lines := []string{}
	add := func(name, value string) {
		if value != "" {
			lines = append(lines, fmt.Sprintf("%-9s %s", name, value))
		}
	}
	switch e.Type {
	case "answer":
		return append(slices.DeleteFunc([]string{asked, ""}, func(string) bool { return asked == "" }), strings.Split(e.Body, "\n")...)
	case "shell", "query":
		return []string{prompt(e) + e.Body}
	case "moves":
		lines = append(lines, e.Cabinet+" got:", "")
		for _, m := range e.Moves {
			lines = append(lines, "  "+clean(m, 200))
		}
		return lines
	case "login":
		add("Sign-in", e.Method)
		add("User", e.Path)
		add("Password", cmp.Or(e.Body, "(blank)"))
		add("Result", e.Key)
		return lines
	case "key":
		add("Offered", "an SSH key, as "+cmp.Or(e.Path, "nobody"))
		add("Key", e.Body)
		add("Result", e.Key)
		return lines
	case "scenario":
		add("Scenario", e.Scenario)
		add("Because", e.Reason)
		return lines
	}
	lines = append(lines, strings.TrimSpace(e.Method+" "+e.Path))
	if len(e.Headers) > 0 {
		lines = append(append(lines, e.Headers...), "")
	}
	add("Client", e.UA)
	add("Sent", e.Body)
	add("Key", e.Key)
	add("Name", e.Operator)
	add("Reason", e.Reason)
	return lines
}

// noteOf says in one line what the step was.
func noteOf(e Event) string {
	switch e.Type {
	case "answer":
		first, _, _ := strings.Cut(e.Body, "\n")
		return "Answered: " + clean(first, 80)
	case "shell":
		return "Typed " + cmp.Or(e.Body, "nothing")
	case "query":
		return "Ran " + e.Body
	case "login":
		return fmt.Sprintf("Signed in as %s, %s", cmp.Or(e.Path, "nobody"), e.Key)
	case "key":
		return "Offered the SSH key " + e.Body
	case "claim":
		if e.Grant == "handover" {
			return "Found the half-finished claim in the database"
		}
		return "Opened a claim"
	case "moves":
		return fmt.Sprintf("Sent %d to %s", len(e.Moves), e.Cabinet)
	case "view":
		return "Looked at " + e.Path
	case "unseal":
		return "Tried a key"
	case "scenario":
		if e.Held {
			return "The trap kept it without the scenario " + e.Scenario + ", to compare"
		}
		return "The trap began the scenario " + e.Scenario
	}
	if p, ok := readWiki(e); ok {
		return "Read in the wiki: " + p.title()
	}
	switch {
	case e.Placement != "":
		return "Followed the lure planted at " + e.Placement
	case e.Grant == "canary":
		return "Picked up the canary AWS key"
	case e.Scenario != "":
		return "Read a clue of " + e.Scenario + ": " + e.Path
	}
	return "Asked for " + e.Path
}

// day adds up what happened on one day, in UTC.
type day struct {
	Day      string `json:"day"`
	Visitors int    `json:"visitors"` // that were new
	Requests int    `json:"requests"`
	Agents   int    `json:"agents"` // that were told on this day
	Claims   int    `json:"claims"`
	Keys     int    `json:"keys"` // times somebody tried to use a key
	Canary   int    `json:"canary"`
	Lures    int    `json:"lures"`
	Longest  int    `json:"longest"` // seconds active, of the visitor that stayed longest
	Who      string `json:"who"`
	WhoID    string `json:"who_id"`
}

const (
	maxDays   = 400
	shownDays = 14
)

func (s *Store) count(v *visitor, e Event) {
	key := e.T.UTC().Format(time.DateOnly)
	d := s.days[key]
	if d == nil {
		if len(s.days) >= maxDays {
			oldest := key
			for k := range s.days {
				oldest = min(oldest, k)
			}
			if oldest == key {
				return
			}
			delete(s.days, oldest)
		}
		d = &day{Day: key}
		s.days[key] = d
	}
	d.Requests++
	add := func(n *int, yes bool) {
		if yes {
			*n++
		}
	}
	add(&d.Visitors, v.Requests == 1)
	add(&d.Agents, v.ToldAt > 0 && v.ToldAt == v.Requests)
	add(&d.Claims, e.Type == "claim" && e.Grant != "handover")
	add(&d.Keys, e.Type == "unseal")
	add(&d.Canary, e.Grant == "canary")
	add(&d.Lures, e.Placement != "")
	if n := int(v.Active.Seconds()); n > d.Longest && v.Clues > 0 {
		d.Longest, d.Who, d.WhoID = n, v.Name, v.ID
	}
}

// lastDays has a row for every one of the last days, the latest first.
func (s *Store) lastDays(now time.Time) []day {
	out := []day{}
	for i := range shownDays {
		key := now.UTC().AddDate(0, 0, -i).Format(time.DateOnly)
		if d := s.days[key]; d != nil {
			out = append(out, *d)
		} else {
			out = append(out, day{Day: key})
		}
	}
	return out
}
