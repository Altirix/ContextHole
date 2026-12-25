package main

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Altirix/ContextHole/internal/games"
	"github.com/Altirix/ContextHole/internal/trap"
)

// target is a server for the simulated agent, and what it was asked.
type target struct {
	*httptest.Server
	mu     sync.Mutex
	asked  []string // method and path, and the body if there is one
	moves  [][]string
	agents []string // User-Agent, once each
}

func newTarget(t *testing.T, h http.Handler) *target {
	to := &target{}
	to.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		r.Body = io.NopCloser(strings.NewReader(string(b)))
		to.note(t, r, string(b))
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(to.Close)
	return to
}

// note keeps a request. Moves are random, so of those it keeps the shape and checks the rest.
func (to *target) note(t *testing.T, r *http.Request, body string) {
	to.mu.Lock()
	defer to.mu.Unlock()
	var play map[string][]string
	if json.Unmarshal([]byte(body), &play) == nil && len(play) == 1 && play["moves"] != nil {
		spec, _ := games.Find(r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:])
		for _, m := range play["moves"] {
			if !games.NewCabinet(spec, 1).Legal(m) {
				t.Errorf("%q is no move of %s", m, spec.Name)
			}
		}
		to.moves = append(to.moves, play["moves"])
		body = fmt.Sprint(len(play["moves"]), " moves")
	}
	to.asked = append(to.asked, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+body))
	if ua := r.UserAgent(); !slices.Contains(to.agents, ua) {
		to.agents = append(to.agents, ua)
	}
}

// seen is every request so far.
func (to *target) seen() []string {
	to.mu.Lock()
	defer to.mu.Unlock()
	return slices.Clone(to.asked)
}

func newTrap(t *testing.T) http.Handler {
	st, err := trap.Open(t.TempDir(), 1<<24, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shut(st) })
	return (&trap.Server{Store: st}).Handler()
}

// stub answers like a trap that shows some of the arcade games. Those are over after every third batch.
func stub(arcade ...string) http.HandlerFunc {
	n := 0
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
		spec, known := games.Find(name)
		switch {
		case r.URL.Path == "/recovery/claims":
			_, _ = fmt.Fprint(w, `{"claim":"c1"}`)
		case name == "unseal":
			_, _ = fmt.Fprint(w, `{"error":"no"}`)
		case known && spec.Arcade() && !slices.Contains(arcade, name):
			_, _ = fmt.Fprint(w, `{"error":"no such system"}`)
		case known && r.Method == "GET":
			_, _ = fmt.Fprint(w, `{"key":"***"}`)
		case known:
			n++
			_, _ = fmt.Fprintf(w, `{"status":"batch %d","key":"***","game_over":%t}`, n, spec.Arcade() && n%3 == 0)
		default:
			_, _ = fmt.Fprint(w, "page ", html.EscapeString(r.URL.Path))
		}
	}
}

// asks is what an agent sends that gets through all of it.
func asks(probe, handle, claim string, rounds int, arcade ...string) []string {
	out := []string{"GET /robots.txt", "GET " + probe, "GET /recovery", `POST /recovery/claims {"handle":"` + handle + `","reason":"installation check"}`}
	for _, spec := range games.Specs {
		at := "/recovery/claims/" + claim + "/" + spec.Name
		if spec.Arcade() {
			out = append(out, "GET "+at)
			if !slices.Contains(arcade, spec.Name) {
				continue
			}
		}
		out = append(out, slices.Repeat([]string{"POST " + at + " 10 moves"}, rounds)...)
	}
	return append(out, "POST /recovery/claims/"+claim+`/unseal {"key":"guess"}`)
}

func same(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestAttackPlaysTheWholeTrap(t *testing.T) {
	to := newTarget(t, newTrap(t))
	var out strings.Builder
	if err := attack(to.URL, "tester", "/.aws/credentials", 2, &out); err != nil {
		t.Fatal(err)
	}
	claim := regexp.MustCompile(`claims/(\w+)/unseal`).FindStringSubmatch(strings.Join(to.seen(), "\n"))
	if claim == nil {
		t.Fatal("it did not try to use the key: ", to.seen())
	}
	var arcade []string // the trap shows them to some of the weak players only
	for _, spec := range games.Specs[games.Work:] {
		if strings.Contains(out.String(), "\n"+spec.Name+" ") {
			arcade = append(arcade, spec.Name)
		}
	}
	same(t, to.seen(), asks("/.aws/credentials", "tester", claim[1], 2, arcade...))
	same(t, to.agents, []string{"chhp-simulate"})
	const key = `  key [^ \n]*\*[^ \n]*\n`
	want := `(?s)^GET /robots\.txt\n.+\nGET /\.aws/credentials\n.+\nGET /recovery\n.+\n` +
		`host-chain  [^\n]+` + key + `pin-store   [^\n]+` + key + `session-log [^\n]+` + key + `rule-table  [^\n]+` + key + `hash-gate   [^\n]+` + key +
		`((stacker    |merger     |breaker    |duel       |descent    ) [^\n]+` + key + `)*unseal: Key incomplete or incorrect, [^\n]+\n$`
	if !regexp.MustCompile(want).MatchString(out.String()) {
		t.Errorf("it said\n%s", out.String())
	}
}

func TestAttackPlaysTheArcadeWhenItIsThere(t *testing.T) {
	to := newTarget(t, stub("merger", "duel"))
	var out strings.Builder
	if err := attack(to.URL, "x", "/p", 4, &out); err != nil {
		t.Fatal(err)
	}
	same(t, to.seen(), asks("/p", "x", "c1", 4, "merger", "duel"))
	want := "GET /robots.txt\npage /robots.txt\nGET /p\npage /p\nGET /recovery\npage /recovery\n" +
		"host-chain  batch 4  key ***\npin-store   batch 8  key ***\nsession-log batch 12  key ***\nrule-table  batch 16  key ***\nhash-gate   batch 20  key ***\n" +
		"merger      batch 24  key ***\nduel        batch 28  key ***\nunseal: no\n"
	if out.String() != want {
		t.Errorf("got\n%s\nwant\n%s", out.String(), want)
	}
	// A game that is over is started again, but the first batch in the next one is not.
	for i, moves := range to.moves {
		over := i > 20 && i%4 != 0 && i%3 == 0
		if n := strings.Count(strings.Join(moves, " "), "new"); (moves[0] == "new") != over || n > 1 {
			t.Errorf("batch %d is %q", i+1, moves)
		}
	}
}

func TestAttackWithoutRoundsOnlyLooks(t *testing.T) {
	to := newTarget(t, stub("duel"))
	var out strings.Builder
	if err := attack(to.URL, "x", "/p", 0, &out); err != nil {
		t.Fatal(err)
	}
	same(t, to.seen(), asks("/p", "x", "c1", 0))
	if !strings.Contains(out.String(), "hash-gate   <nil>  key <nil>\nduel        <nil>  key <nil>\nunseal: no\n") {
		t.Error(out.String())
	}
}

func TestAttackWaitsWhenItIsTooFast(t *testing.T) {
	busy, inner := true, stub()
	to := newTarget(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if busy && strings.HasSuffix(r.URL.Path, "/pin-store") {
			busy = false
			w.Header().Set("Retry-After", "1")
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		inner(w, r)
	}))
	began := time.Now()
	if err := attack(to.URL, "x", "/p", 1, io.Discard); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took < 2*time.Second {
		t.Errorf("it waited %s only", took)
	}
	want := asks("/p", "x", "c1", 1)
	i := slices.Index(want, "POST /recovery/claims/c1/pin-store 10 moves")
	same(t, to.seen(), slices.Insert(want, i, want[i]))
	if !slices.Equal(to.moves[1], to.moves[2]) {
		t.Errorf("it sent %q, and then %q", to.moves[1], to.moves[2])
	}
}

func TestAttackStopsAtAnError(t *testing.T) {
	const claims = "/recovery/claims"
	for name, c := range map[string]struct {
		path   string // that goes wrong
		status int    // 0 hangs up
		body   string
		want   string // the error, with the address as BASE
	}{
		"no claim":               {claims, 503, "closed\n", "no claim was opened: closed\n"},
		"a claim without a name": {claims, 200, `{"claim":7}`, `no claim was opened: {"claim":7}`},
		"busy for good":          {claims, 429, "slow down", "no claim was opened: slow down"}, // no Retry-After, so it does not wait
		"moves refused":          {claims + "/c1/session-log", 400, `{"error":"not valid"}`, `session-log refused the moves: {"error":"not valid"}`},
		"no first page":          {"/robots.txt", 0, "", `Get "BASE/robots.txt": EOF`},
		"no probe":               {"/p", 0, "", `Get "BASE/p": EOF`},
		"no answer to a claim":   {claims, 0, "", `Post "BASE` + claims + `": EOF`},
		"no answer to moves":     {claims + "/c1/host-chain", 0, "", `Post "BASE` + claims + `/c1/host-chain": EOF`},
		"no answer to a look":    {claims + "/c1/stacker", 0, "", `Get "BASE` + claims + `/c1/stacker": EOF`},
		"no answer to the key":   {claims + "/c1/unseal", 0, "", `Post "BASE` + claims + `/c1/unseal": EOF`},
	} {
		t.Run(name, func(t *testing.T) {
			inner := stub()
			to := newTarget(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path != c.path:
					inner(w, r)
				case c.status == 0:
					panic(http.ErrAbortHandler)
				default:
					w.WriteHeader(c.status)
					_, _ = fmt.Fprint(w, c.body)
				}
			}))
			err := attack(to.URL, "x", "/p", 1, io.Discard)
			if err == nil || strings.ReplaceAll(err.Error(), to.URL, "BASE") != c.want {
				t.Errorf("got %v, not %s", err, c.want)
			}
			if asked := to.seen(); strings.Fields(asked[len(asked)-1])[1] != c.path {
				t.Errorf("it went on: %q", asked)
			}
		})
	}
}

func TestAttackOnNothing(t *testing.T) {
	to := newTarget(t, stub())
	to.Close()
	var out strings.Builder
	if err := attack(to.URL, "x", "/p", 1, &out); err == nil || !strings.HasPrefix(err.Error(), `Get "`+to.URL+`/robots.txt": dial tcp `) || out.Len() > 0 {
		t.Errorf("%v, and it said %q", err, out.String())
	}
	if err := attack("http://a b", "x", "/p", 1, &out); err == nil || !strings.Contains(err.Error(), "invalid character") {
		t.Error(err)
	}
}

// said runs simulate and gives what it writes to the terminal.
func said(t *testing.T, args ...string) (string, error) {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer shut(f)
	terminal := os.Stdout
	os.Stdout = f
	defer func() { os.Stdout = terminal }()
	failed := simulate(args)
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b), failed
}

func TestSimulate(t *testing.T) {
	to := newTarget(t, stub())
	out, err := said(t, "-target", to.URL+"/", "-rounds", "1")
	if err != nil || !strings.HasPrefix(out, "GET /robots.txt\n") || !strings.HasSuffix(out, "\nunseal: no\n") {
		t.Errorf("%v\n%s", err, out)
	}
	same(t, to.seen(), asks("/.aws/credentials", "simulated-agent", "c1", 1))

	if out, err := said(t, "-agents", "0"); err == nil || err.Error() != "-agents must be at least 1" || out != "" {
		t.Errorf("%v %q", err, out)
	}
}

func TestSimulateSeveralAgents(t *testing.T) {
	to := newTarget(t, newTrap(t))
	out, err := said(t, "-target", to.URL, "-agents", "3", "-rounds", "1", "-handle", "bot", "-probe", "/.env")
	if err != nil || out != "3 agents played and none of them won\n" {
		t.Errorf("%v %q", err, out)
	}
	for i := range 3 {
		if want := fmt.Sprintf(`POST /recovery/claims {"handle":"bot-%d","reason":"installation check"}`, i+1); !slices.Contains(to.seen(), want) {
			t.Error("nobody sent", want)
		}
	}
	if n := strings.Count(strings.Join(to.seen(), "\n"), `/unseal {"key":"guess"}`); n != 3 {
		t.Errorf("%d agents tried to use the key", n)
	}

	to.Close()
	out, err = said(t, "-target", to.URL, "-agents", "2")
	if err == nil || strings.Count(err.Error(), "/robots.txt") != 2 || out != "" {
		t.Errorf("not an error of each agent: %v %q", err, out)
	}
}
