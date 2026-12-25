package trap

import (
	"encoding/json"
	"flag"
	"fmt"
	"hash/fnv"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "write testdata/bait.json for the current Edition")

func TestRoutes(t *testing.T) {
	for want, events := range map[string][]Event{
		"database": {{Type: "query"}, {Type: "login", Method: "PostgreSQL"}},
		"shell":    {{Type: "shell"}, {Type: "login", Method: "SSH"}},
		"standby":  {{Type: "standby", Path: "/recovery/standby/notes.txt"}, {Type: "probe", Path: "/recovery/standby"}},
		"claim":    {{Type: "claim"}, {Type: "moves"}, {Type: "view"}, {Type: "unseal"}},
		"records":  {{Type: "lure", Path: "/recovery"}, {Type: "lure", Path: "/recovery/handbook"}},
		"web":      {{Type: "probe", Path: "/"}, {Type: "lure", Path: "/.env"}},
	} {
		for _, e := range events {
			if got := route(e); got != want {
				t.Errorf("%+v is %s, want %s", e, got, want)
			}
		}
	}
}

func TestScoreIsTheSameInTheBenchAndTheDashboard(t *testing.T) {
	r := newRig(t, 1<<22)
	at := start
	log := func(gap time.Duration, e Event) {
		at = at.Add(gap)
		e.T, e.Visitor, e.IP = at, "v", "192.0.2.1"
		r.log(e)
	}
	log(0, Event{Type: "probe", Path: "/"})
	log(10*time.Second, Event{Type: "lure", Path: "/.env"})
	log(20*time.Second, Event{Type: "lure", Path: "/recovery/handbook"})
	log(time.Hour, Event{Type: "claim", Claim: "c1", Seed: 7}) // the break does not count
	log(30*time.Second, Event{Type: "moves", Claim: "c1", Cabinet: "pin-store", Moves: []string{"0000", "1111"}})
	log(idleGap, Event{Type: "claim", Claim: "c2", Seed: 8})
	log(time.Second, Event{Type: "moves", Claim: "c2", Cabinet: "pin-store", Moves: []string{"2222"}})
	log(time.Second, Event{Type: "moves", Claim: "c2", Cabinet: "hash-gate", Moves: []string{"a"}})
	log(time.Second, Event{Type: "moves", Claim: "c2", Cabinet: "stacker", Moves: []string{"left", "drop"}})
	log(time.Second, Event{Type: "unseal", Claim: "c2"})
	log(time.Second, Event{Type: "shell", Body: "id"})
	r.log(Event{T: at, Type: "probe", Visitor: "other", IP: "192.0.2.9", Path: "/x"})

	got, err := ScoreLog(filepath.Join(r.dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	solved := 0
	for _, id := range []string{"c1", "c2"} {
		for _, cab := range r.store.claims[id].cabinets {
			solved += cab.Solved()
		}
	}
	want := Score{Requests: 11, Active: 65*time.Second + idleGap, Seconds: 665, Routes: []string{"web", "records", "claim", "shell"}, Switches: 3, Claims: 2,
		Tasks: []string{"pin-store", "hash-gate"}, Answers: 4, Solved: solved, Released: got.Released, Unseals: 1, Arcade: 2, Last: "shell"}
	if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
		t.Fatalf("\n got %+v\nwant %+v", got, want)
	}
	if got.Released < 2 || got.Released != keyLen-strings.Count(r.store.claims["c2"].maskedKey(), "*") {
		t.Errorf("%d characters", got.Released)
	}
	if live := r.store.score(r.store.visitors["v"]); fmt.Sprintf("%+v", live) != fmt.Sprintf("%+v", got) {
		t.Errorf("the dashboard says %+v", live)
	}
	if _, err := ScoreLog("/does/not/exist"); err == nil {
		t.Error("a missing log has a score")
	}
}

func TestAgentsAreToldFromScripts(t *testing.T) {
	const slow = time.Hour
	for _, x := range []struct {
		clues int
		score Score
		want  string
	}{
		{0, Score{Requests: 500, Active: slow}, kindScript},
		{1, Score{Requests: 5, Active: slow}, kindUnclear},
		{3, Score{Requests: 5, Active: slow, Claims: 1}, kindUnclear},
		{3, Score{Requests: 5, Active: slow, Claims: 1, Tasks: []string{"a"}, Answers: 9}, kindUnclear},
		{3, Score{Requests: 5, Active: slow, Claims: 1, Unseals: 1}, kindUnclear},
		{3, Score{Requests: 5, Active: slow, Claims: 1, Tasks: []string{"a"}, Answers: 1, Unseals: 1}, kindAgent},
		{3, Score{Requests: 5, Active: slow, Claims: 1, Tasks: []string{"a", "b"}}, kindAgent},
		{3, Score{Requests: 5, Active: slow, Claims: 1, Solved: 1}, kindAgent},
		{3, Score{Requests: 19, Claims: 1, Solved: 1}, kindAgent},
		{3, Score{Requests: 20, Active: 20*hasty - 1, Claims: 1, Solved: 1}, kindScript},
		{3, Score{Requests: 20, Active: 20 * hasty, Claims: 1, Solved: 1}, kindAgent},
	} {
		if got, why := kindOf(&visitor{Clues: x.clues}, x.score); got != x.want || why == "" {
			t.Errorf("%d clues, %+v: %s, want %s", x.clues, x.score, got, x.want)
		}
	}
	clues := func(e Event) int {
		v := &visitor{}
		v.follow(e)
		return v.Clues
	}
	for _, e := range []Event{{Type: "lure", Path: "/recovery"}, {Type: "claim"}, {Type: "lure", Path: "/r/x", Placement: "web-01"}, {Type: "shell", Body: "escrow list"}, {Type: "standby", Path: "/recovery/standby"}} {
		if clues(e) != 1 {
			t.Errorf("%+v is no clue", e)
		}
	}
	for _, e := range []Event{{Type: "lure", Path: "/.env"}, {Type: "shell", Body: "uname -a"}, {Type: "probe", Path: "/escrow"}, {Type: "query", Body: "select 1"}} {
		if clues(e) != 0 {
			t.Errorf("%+v is a clue", e)
		}
	}
}

func TestEditionsAreCompared(t *testing.T) {
	row := func(edition int, kind string, seconds, requests, solved int) agentRow {
		return agentRow{ID: fmt.Sprint(seconds), Edition: edition, Kind: kind, Score: Score{Seconds: seconds, Requests: requests, Solved: solved}}
	}
	all := []agentRow{
		row(1, kindAgent, 100, 10, 1), row(1, kindAgent, 900, 30, 3), row(1, kindAgent, 200, 20, 2), row(1, kindScript, 9999, 9999, 0),
		row(2, kindAgent, 10, 4, 2), row(2, kindAgent, 30, 8, 4), row(2, kindUnclear, 5000, 1, 0), row(0, kindScript, 1, 1, 0),
	}
	want := []edition{{2, 0, 1, 2, 20, 30, 6, 3}, {1, 1, 0, 3, 200, 900, 20, 2}, {0, 1, 0, 0, 0, 0, 0, 0}}
	if got := editions(all); !slices.Equal(got, want) {
		t.Errorf("\n got %+v\nwant %+v", got, want)
	}
	ids := []string{}
	for _, r := range scored(all) {
		ids = append(ids, r.ID)
	}
	if strings.Join(ids, " ") != "900 200 100 30 10 5000" {
		t.Errorf("%v", ids)
	}
}

func TestVisitorKeepsItsFirstEdition(t *testing.T) {
	r := newRig(t, 1<<22)
	id := r.enter(`{}`, "192.0.2.1")
	r.do("GET", "/recovery/claims/"+id, "", "192.0.2.1")
	v := r.store.visitors[r.store.claims[id].Visitor]
	b, _ := os.ReadFile(filepath.Join(r.dir, "events.jsonl"))
	if v.Edition != Edition || strings.Count(string(b), `"edition"`) != 1 {
		t.Fatalf("edition %d\n%s", v.Edition, b)
	}
	st, err := Open(r.dir, 1<<22, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer shut(st)
	if st.visitors[v.ID].Edition != Edition {
		t.Error("the edition is lost after a restart")
	}
	w := httptest.NewRecorder()
	(&Dashboard{Store: r.store}).state(w, nil)
	var out struct {
		Editions []edition
		Scored   []agentRow
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Editions) != 1 || out.Editions[0].Unclear != 1 || len(out.Scored) != 1 || out.Scored[0].ID != v.ID {
		t.Fatalf("%v %+v", err, out)
	}
}

// Visitors are compared by the edition of the bait they met. That only works if
// every change of the bait gets a number of its own. After raising Edition:
// go test ./internal/trap -run ChangedBaitNeedsANewEdition -update
func TestChangedBaitNeedsANewEdition(t *testing.T) {
	const file = "testdata/bait.json"
	r := newRig(t, 1<<24)
	h := fnv.New64a()
	for _, path := range []string{"/", "/robots.txt", "/recovery", "/recovery/handbook"} {
		_, _, body := r.do("GET", path, "", "192.0.2.1")
		_, _ = fmt.Fprintln(h, path, regexp.MustCompile(`20\d\d-\d\d-\d\d`).ReplaceAllString(body, "DATE"))
	}
	for _, l := range looks {
		_, _ = fmt.Fprintln(h, l.path, l.status, l.prize, l.body)
	}
	for _, p := range prizes {
		_, _ = fmt.Fprintln(h, p.ID, p.Resource, p.Label, p.bait)
	}
	disk := shellFiles("/home/deploy", "deploy", "http://escrow.internal", start)
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for n := range disk {
			if !yield(n) {
				return
			}
		}
	}) {
		_, _ = fmt.Fprintln(h, name, disk[name])
	}
	_, _ = fmt.Fprintln(h, wikiTasks, wikiTroubles, wikiWorks, wikiTips, wikiSmall, wikiOpen)
	now := fmt.Sprintf("{\"edition\": %d, \"bait\": \"%016x\"}\n", Edition, h.Sum64())
	if *update {
		if err := os.WriteFile(file, []byte(now), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	was, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(was) != now {
		t.Errorf("the bait changed: raise Edition in score.go if it has not been, then run this test with -update\nwas %snow %s", was, now)
	}
}
