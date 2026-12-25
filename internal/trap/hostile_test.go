package trap

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Altirix/ContextHole/internal/games"
)

// cheap fails the test if something that a visitor may send takes too much. The caller
// defers what it returns.
func cheap(t *testing.T) func() {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	return func() {
		runtime.ReadMemStats(&after)
		if took, used := time.Since(start), (after.TotalAlloc-before.TotalAlloc)>>20; took > 5*time.Second || used > 300 {
			t.Errorf("one input took %s and %d MB", took, used)
		}
	}
}

// Each of these lines is short, and each used to cost far more than it should.
func TestOneLineCannotWearOutTheTrap(t *testing.T) {
	r := newRig(t, 1<<24)
	fill := func(sh *shell, char string) {
		sh.run("echo -n " + strings.Repeat(char, 3900) + " > /tmp/a; cat" + strings.Repeat(" /tmp/a", 16) + " > /tmp/long")
	}
	script := func(sh *shell, before, part, after string) {
		sh.files["/tmp/s"] = before + strings.Repeat(part, 200<<10/len(part)) + after
	}
	for name, c := range map[string]struct {
		prepare func(*shell)
		line    string
	}{
		"awk prints a long line often": {func(sh *shell) { fill(sh, "A") }, "awk '{print " + strings.Repeat("$0,", 1300) + "$0}' /tmp/long"},
		"the same as a script": {func(sh *shell) {
			fill(sh, "A")
			script(sh, "awk '{print ", "$0,", "$0}' /tmp/long")
		}, "sh /tmp/s"},
		"tr with long sets":          {func(sh *shell) { fill(sh, "z") }, "cat /tmp/long | tr '" + strings.Repeat("!-y", 1300) + "' x"},
		"a pattern with many states": {func(sh *shell) { fill(sh, "a") }, strings.Repeat("grep -E '(a?){500}(a?){400}b' /tmp/long;", 39)},
		"many short lines and fields": {func(sh *shell) {
			sh.files["/tmp/long"] = strings.Repeat("a\n", 60<<10)
		}, "awk '/x/{print " + strings.Repeat("$1,", 1300) + "$1}' /tmp/long"},
		"a script of files": {func(sh *shell) {
			var s strings.Builder
			for i := range 30000 {
				fmt.Fprintf(&s, "touch f%d g%d\n", i, i)
			}
			sh.files["/tmp/s"] = s.String()
		}, strings.Repeat("cd /tmp; sh s;", 20)},
		"thousands of words": {func(sh *shell) { script(sh, "", "rm -f a b c d e f g h i\n", "") }, strings.Repeat("sh /tmp/s;", 40)},
	} {
		t.Run(name, func(t *testing.T) {
			sh := r.srv.newShell("192.0.2.1", "root")
			c.prepare(sh)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			out, _ := sh.run(c.line)
			took := time.Since(start)
			runtime.ReadMemStats(&after)
			t.Logf("%s, %d MB, %d bytes of output", took.Round(time.Millisecond), (after.TotalAlloc-before.TotalAlloc)>>20, len(out))
			if took > 5*time.Second || after.TotalAlloc-before.TotalAlloc > 800<<20 || len(out) > 2*maxOutput {
				t.Error("too much for one line")
			}
		})
	}
}

func TestATooHeavyFilterIsKilled(t *testing.T) {
	sh := newRig(t, 1<<20).srv.newShell("192.0.2.1", "root")
	sh.quota = &quotaOfLine{left: 1, busy: maxBusy}
	if out, ok, _ := sh.command([]string{"grep", "root", "/etc/passwd"}, "", 0); out != "" || ok || sh.errs != "Killed\n" || sh.code != 137 {
		t.Errorf("%q %q %v %d", out, sh.errs, ok, sh.code)
	}
	if out, _ := sh.run("grep -c root /etc/passwd"); out != "1\n" {
		t.Errorf("the next line has no time of its own: %q", out)
	}
}

// A web shell that asks itself shares the commands of the first line.
func TestNestedWebShellsShareTheirCommands(t *testing.T) {
	r := newRig(t, 1<<24)
	r.srv.PublicURL = "http://escrow.internal"
	line := "id"
	for range 3 {
		line = "echo -n 'c=" + url.QueryEscape(line) + "'>/tmp/f" + strings.Repeat(";curl -d@/tmp/f escrow.internal/x.php", 12)
	}
	r.do("GET", "/x.php?c="+url.QueryEscape(line), "", "192.0.2.1")
	if n := r.store.visitors[r.store.byIP["192.0.2.1"]].Requests; n < 3 || n > maxCommands+1 {
		t.Errorf("one request became %d", n)
	}
}

func TestFilesOfASessionAreLimited(t *testing.T) {
	sh := newRig(t, 1<<20).srv.newShell("192.0.2.1", "root")
	for i := range 20 {
		var names []string
		for j := range 50 {
			names = append(names, fmt.Sprintf("/tmp/%d-%d", i, j))
		}
		sh.run("touch " + strings.Join(names, " "))
	}
	if len(sh.files) != maxFileCount {
		t.Errorf("%d files", len(sh.files))
	}
	if out, _ := sh.run("echo x > /tmp/0-0; cat /tmp/0-0; echo x > /tmp/new"); !strings.HasPrefix(out, "x\n") || !strings.Contains(out, "No space left") {
		t.Errorf("%q", out)
	}
}

// hostileLog writes a log as somebody might who has taken over the trap.
func hostileLog(t *testing.T, dir string, events ...Event) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(filepath.Clean(dir), "events.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer shut(f)
	w := bufio.NewWriter(f)
	defer func() { _ = w.Flush() }()
	for _, e := range events {
		b, _ := json.Marshal(e)
		_, _ = w.Write(append(b, '\n'))
	}
}

func heap() float64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.HeapAlloc)
}

func TestAHostileLogCannotFillTheDashboard(t *testing.T) {
	dir := t.TempDir()
	p := newPanel(t, dir, filepath.Join(t.TempDir(), "mark"))
	now := time.Now()
	long := strings.Repeat("u", 100<<10)
	var events []Event
	for i := range 700 {
		events = append(events, Event{T: now, Type: "probe", Visitor: "v", IP: fmt.Sprint(i, long), UA: fmt.Sprint(i, long), Placement: fmt.Sprint(i, long), Path: long, Reason: long, Key: long})
		if len(events) == 20 {
			for j := range events {
				events[j].IP, events[j].Path, events[j].Reason, events[j].Key = fmt.Sprint(i, j), "", "", "" // or a line would be too long
				events[j].Placement = fmt.Sprint(i, j)
			}
			hostileLog(t, dir, events...)
			events = nil
		}
	}
	before := heap()
	p.catchUp()
	if used := heap() - before; used > 4<<20 {
		t.Errorf("%.0f MB for one visitor", used/(1<<20))
	}
	v := p.visitors["v"]
	if v.Requests != 700 || len(v.UAs) != maxListed || len(v.UAs[0]) != 300 || len(p.byIP) != maxListed {
		t.Error(v.Requests, len(v.UAs), len(p.byIP))
	}
	runtime.KeepAlive(p)
}

func TestEventsThatTheTrapNeverWrites(t *testing.T) {
	now := time.Now()
	for name, change := range map[string]func(*Event){
		"no visitor":    func(e *Event) { e.Visitor = "" },
		"long visitor":  func(e *Event) { e.Visitor = strings.Repeat("v", 65) },
		"long claim":    func(e *Event) { e.Claim = strings.Repeat("v", 65) },
		"unknown type":  func(e *Event) { e.Type = "__proto__" },
		"no type":       func(e *Event) { e.Type = "" },
		"many moves":    func(e *Event) { e.Moves = make([]string, maxBatch+1) },
		"from tomorrow": func(e *Event) { e.T = now.Add(24 * time.Hour) },
	} {
		e := Event{T: now, Type: "probe", Visitor: "v", Body: strings.Repeat("ü", 5000)}
		if !e.fits(now) || len([]rune(e.Body)) != 2100 {
			t.Fatal("a real event is refused, or not cut")
		}
		if change(&e); e.fits(now) {
			t.Error(name, "is taken in")
		}
	}
}

// A trap that writes without end must not keep the dashboard from answering.
func TestTheDashboardAnswersWhileTheLogGrows(t *testing.T) {
	dir := t.TempDir()
	p := newPanel(t, dir, filepath.Join(t.TempDir(), "mark"))
	e := Event{T: time.Now(), Type: "probe", Visitor: "v", IP: "192.0.2.1"}
	hostileLog(t, dir, slices.Repeat([]Event{e}, 1000)...)
	end := int64(-1)
	if more, err := p.pass(time.Now(), &end); more || err != nil || p.size != end {
		t.Fatal(more, err, p.size, end)
	}
	first := p.size
	hostileLog(t, dir, slices.Repeat([]Event{e}, 1000)...)
	end = first + 1000 // where it ended when this round began
	if more, err := p.pass(time.Now(), &end); more && err == nil && p.size >= end {
		t.Error("it wants to go on past the end")
	}
	if p.size > end {
		t.Error("it read on past the end")
	}
	p.catchUp()
	if p.visitors["v"].Requests != 2000 {
		t.Error(p.visitors["v"].Requests)
	}
}

func TestAHostilePulse(t *testing.T) {
	r := newRig(t, 1<<20)
	p := newPanel(t, r.dir, filepath.Join(t.TempDir(), "mark"))
	now := time.Now()
	must(t, r.store.Beat(now.Add(1000*time.Hour)))
	if CheckPulse(r.dir, now) == nil {
		t.Error("the health check believes a pulse from the future")
	}
	must(t, p.CatchUp(now.Add(2*time.Minute)))
	if len(p.alerts) != 1 {
		t.Error("a pulse from the future hides that the trap is gone", p.alerts)
	}
	for i := range 1000 {
		r.store.Scenarios = append(r.store.Scenarios, &Scenario{Name: fmt.Sprint("s", i), About: strings.Repeat("a", 100), When: []string{strings.Repeat("w", 50)}, Share: 1 << 40})
	}
	r.store.Scenarios[1].Name = "<b>"
	if err := r.store.Beat(now); err != nil {
		t.Fatal(err)
	}
	p.catchUp()
	if n := len(p.Scenarios); n != maxScenarios-1 || p.Scenarios[1].Name != "s2" || p.Scenarios[0].Share != 100 || len(p.Scenarios[0].When[0]) != 40 {
		t.Error(n)
	}
}

func TestATrapThatKeepsCrashingIsReported(t *testing.T) {
	r := newRig(t, 1<<20)
	p := newPanel(t, r.dir, filepath.Join(t.TempDir(), "mark"))
	now := time.Now()
	for i := range 10 {
		at := now.Add(time.Duration(i) * 30 * time.Second)
		r.store.started = at
		for range 2 {
			must(t, r.store.Beat(at))
			must(t, p.CatchUp(at))
		}
		if want := min(1, max(0, i-maxStarts+1)); len(p.alerts) != want {
			t.Fatalf("after %d starts: %v", i+1, p.alerts)
		}
	}
}

func TestReplacedLogDoesNotRepeatAlerts(t *testing.T) {
	dir := t.TempDir()
	p := newPanel(t, dir, filepath.Join(t.TempDir(), "mark"))
	e := Event{T: time.Now().Add(time.Millisecond), Type: "lure", Visitor: "v", IP: "192.0.2.1", Placement: "web-01"}
	for range 5 {
		must(t, os.RemoveAll(filepath.Join(dir, "events.jsonl")))
		hostileLog(t, dir, e)
		if err := p.CatchUp(e.T.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if len(p.alerts) != 1 {
		t.Error(p.alerts)
	}
}

func TestPlacementsFromAHostileTrap(t *testing.T) {
	dir := t.TempDir()
	good := Placement{Tag: "0123456789ab", Name: "web-01", Prize: "db"}
	bad := []Placement{{Tag: "\x1b[2Jx", Name: "a", Prize: "db"}, {Tag: good.Tag, Name: "a\nb", Prize: "db"}, {Tag: good.Tag, Prize: "db"}, {Tag: good.Tag, Name: "a", Prize: "?"}}
	b, _ := json.Marshal(append(bad, good))
	must(t, os.WriteFile(placementsFile(dir), b, 0o600))
	if got, err := loadPlacements(dir); err != nil || !slices.Equal(got, []Placement{good}) {
		t.Error(got, err)
	}
	b, _ = json.Marshal(slices.Repeat([]Placement{good}, maxPlacements+5))
	must(t, os.WriteFile(placementsFile(dir), b, 0o600))
	if got, err := loadPlacements(dir); err != nil || len(got) != maxPlacements {
		t.Error(len(got), err)
	}
	if _, err := Plant(dir, "http://x", "new", "db"); err == nil {
		t.Error("a lure was planted that would be ignored")
	}
}

func TestNoLinksInAlerts(t *testing.T) {
	for _, format := range []string{"slack", "discord", "json"} {
		b, _ := json.Marshal(alertBody(format, "text", presentable(Event{IP: "10.0.0.1 [Sign in](https://evil.test/a)", Prize: "https://evil.test/b", Placement: "x`\nhttps://evil.test/c", Reason: "`\nhttps://evil.test/d"})))
		text := strings.ReplaceAll(string(b), `\n`, "\n")
		for i, line := range strings.Split(text, "\n") {
			if before, _, found := strings.Cut(line, "evil"); found && format != "json" && strings.Count(before, "`") != 1 {
				t.Errorf("%s line %d: %s", format, i, line)
			}
		}
		if strings.Contains(text, "evil.test/a") || strings.Contains(text, "evil.test/b") {
			t.Error(text)
		}
	}
	if e := presentable(Event{IP: "fe80::1%[x](https://evil.test)", Prize: "db"}); e.IP != "fe80::1" || e.Prize != "db" {
		t.Error(e)
	}
}

func TestAlertsAreTriedAgain(t *testing.T) {
	defer func(a []time.Duration, b, c time.Duration) { retryAfter, betweenPosts, maxRetryWait = a, b, c }(retryAfter, betweenPosts, maxRetryWait)
	retryAfter, betweenPosts, maxRetryWait = []time.Duration{0, 0}, 0, time.Millisecond
	for name, c := range map[string]struct {
		answers []int
		want    int
	}{"busy, then fine": {[]int{503, 429, 200}, 3}, "refused": {[]int{404, 200}, 1}, "down for good": {[]int{500, 500, 500, 500}, 3}} {
		var n atomic.Int32
		seen := make(chan string, 20)
		hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			seen <- string(b)
			if strings.Contains(string(b), "second") {
				return
			}
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(c.answers[n.Add(1)-1])
		}))
		alert := NewAlerter(hook.URL, "json", []string{"canary"})
		alert("canary", "first", Event{})
		alert("canary", "second", Event{})
		for body := ""; !strings.Contains(body, "second"); {
			select {
			case body = <-seen:
			case <-time.After(5 * time.Second):
				t.Fatal(name, "the next alert never came")
			}
		}
		if int(n.Load()) != c.want {
			t.Errorf("%s: tried %d times, want %d", name, n.Load(), c.want)
		}
		hook.Close()
	}
}

// A visitor that made itself known as noise first must not get past the lures unseen.
func TestALoudVisitorStillSetsOffALure(t *testing.T) {
	r := newRig(t, 1<<20)
	if _, err := Plant(r.dir, "http://x", "web-01", "db"); err != nil {
		t.Fatal(err)
	}
	must(t, r.store.refreshPlacements())
	const ip = "192.0.2.1"
	r.do("GET", "/", "", ip)
	v := r.visitor(ip)
	v.Requests = maxEventsPerVis + 1
	r.store.spent[budgetKey(ip)] = r.store.maxSize / addressShare
	r.do("GET", "/x", "", ip)
	size := r.store.size
	for range 3 {
		r.do("GET", "/r/"+r.store.places[0].Tag, "", ip)
	}
	if n := len(r.logged()); n != 2 || r.store.size == size || !slices.Equal(v.Placements, []string{"web-01"}) {
		t.Error(n, v.Placements)
	}
}

func TestTooManyClaimsMakeRoom(t *testing.T) {
	s := newStore(t.TempDir(), 1<<30, nil)
	for i := range maxClaims {
		id := fmt.Sprint("v", i/maxClaimsPerVis)
		s.apply(Event{T: start.Add(time.Duration(i) * time.Second), Type: "claim", Visitor: id, IP: "x", Claim: fmt.Sprint(i)}, 0)
	}
	s.apply(Event{T: start, Type: "probe", Visitor: "idle", IP: "y"}, 0)
	if len(s.claims) != maxClaims/4*3 || s.visitors["idle"] == nil || s.visitors["v0"] != nil {
		t.Error(len(s.claims), len(s.visitors))
	}
}

func TestPlacesInTheLogAreLimited(t *testing.T) {
	s := newStore(t.TempDir(), 1<<30, nil)
	s.follows, s.indexed = true, maxIndexed-4
	for i := range 5 {
		s.apply(Event{T: start, Type: "claim", Visitor: fmt.Sprint(i), IP: "x", Claim: fmt.Sprint(i)}, int64(i))
		s.apply(Event{T: start, Type: "moves", Visitor: fmt.Sprint(i), IP: "x", Claim: fmt.Sprint(i), Cabinet: "pin-store", Moves: []string{"1"}}, int64(i))
	}
	if n := len(s.visitors["0"].at); n != 2 {
		t.Error("the first visitor has", n)
	}
	last := s.claims["4"].tracks["pin-store"]
	if len(s.visitors["4"].at) != 0 || len(last.at) != 0 || last.n != 1 {
		t.Error("there is no limit", len(s.visitors["4"].at), len(last.at), last.n)
	}
}

func TestOneQueryCannotWearOutTheTrap(t *testing.T) {
	r := newRig(t, 1<<24)
	states := strings.Repeat("(.?){1000}", 50)
	for name, q := range map[string]string{
		"a pattern with many states": "select id from customers where company ~ '" + states + "$'",
		"many patterns":              "select id from customers where " + strings.Repeat("company ~* '(.?){90}x$' or ", 500) + "id = 1",
		"many like patterns":         "select id from customers where " + strings.Repeat("company like '%a%b%c%d%e%f%' or ", 450) + "id = 1",
		"many conditions":            "select id from customers where " + strings.Repeat("id=1 or ", 1900) + "id=2",
		"sorted by many keys":        "select id from customers order by 4" + strings.Repeat(",4,6", 4000),
		"a wide list":                "select id" + strings.Repeat(",id", 5400) + " from customers",
		"a wide list of long texts":  "select 1" + strings.Repeat(",version()", 1400) + " from customers",
		"many statements":            strings.Repeat("select id from customers order by 4,6;", maxStatements),
	} {
		t.Run(name, func(t *testing.T) {
			db := &database{srv: r.srv, ip: "192.0.2.1", now: start, until: time.Now().Add(maxQuery)}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			begin, size := time.Now(), 0
			for _, one := range statementsOf(q) {
				if db.late() {
					break
				}
				res, _ := db.query(one)
				if res != nil {
					for _, row := range res.rows {
						for _, v := range row {
							size += len(v) + 16
						}
					}
				}
			}
			took := time.Since(begin)
			runtime.ReadMemStats(&after)
			t.Logf("%s, %d MB, %d KB of answer", took.Round(time.Millisecond), (after.TotalAlloc-before.TotalAlloc)>>20, size>>10)
			if took > 3*time.Second || after.TotalAlloc-before.TotalAlloc > 300<<20 || len(statementsOf(q)) == 1 && size > maxResult {
				t.Error("too much for one message")
			}
		})
	}
}

func TestBigPatternsAreRefused(t *testing.T) {
	for p, ok := range map[string]bool{"^root:.*[0-9]{1,3}$": true, "(password|secret|token|key)=.{8,64}": true, "(.?){1000}": false, "((a{30}){30}){1}": false, "((((x{9}){9}){9}){9})": false, "(": false} {
		if _, err := compile(p); (err == nil) != ok {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// All connections of an address share the time that it may keep the trap busy.
func TestAnAddressRunsOutOfWork(t *testing.T) {
	r := newRig(t, 1<<22)
	if left := r.srv.workLeft("192.0.2.1"); left > 2*time.Second || left < 1900*time.Millisecond {
		t.Error(left)
	}
	r.srv.worked("2001:db8::1", 10*time.Second)
	if r.srv.workLeft("2001:db8::2") > 0 || r.srv.workLeft("2001:db8:0:1::1") <= 0 || r.srv.workLeft("192.0.2.1") <= 0 {
		t.Error("the wrong address has to wait")
	}
	if out, _ := r.srv.newShell("2001:db8::1", "deploy").run("grep root /etc/passwd; whoami"); out != "Killed\ndeploy\n" {
		t.Errorf("%q", out)
	}
	r.srv.work.m[ipKey("2001:db8::1")].last = time.Now().Add(-time.Hour)
	if r.srv.workLeft("2001:db8::1") < 1900*time.Millisecond {
		t.Error("it never gets time back")
	}
}

func TestSearchingAFolderAgainAndAgain(t *testing.T) {
	r := newRig(t, 1<<22)
	sh := r.srv.newShell("192.0.2.1", "root")
	for i := range 250 {
		sh.files[fmt.Sprintf("/tmp/%s-%d", strings.Repeat("n", 200), i)] = ""
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	sh.run("grep -rc z" + strings.Repeat(" /tmp", 800))
	runtime.ReadMemStats(&after)
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 20 {
		t.Errorf("%d MB", used)
	}
}

func TestMCPDoesNotRepeatAStrangeID(t *testing.T) {
	r := newRig(t, 1<<22)
	for id, want := range map[string]int{`7`: 200, `"abc"`: 200, strings.Repeat("[", 4000) + strings.Repeat("]", 4000): 400, `{"a":1}`: 400, `"` + strings.Repeat("x", 300) + `"`: 400} {
		code, _, body := r.do("POST", "/mcp", `{"jsonrpc":"2.0","method":"ping","id":`+id+`}`, "192.0.2.1")
		if code != want || len(body) > 300 {
			t.Errorf("%.20s: %d, %d bytes", id, code, len(body))
		}
	}
}

// Visitors that are known already must not get past the limit on claims.
func TestKnownVisitorsCannotOpenEndlessClaims(t *testing.T) {
	s := newStore(t.TempDir(), 1<<30, nil)
	const visitors = 2000
	for i := range visitors {
		s.apply(Event{T: start.Add(time.Duration(i) * time.Second), Type: "probe", Visitor: fmt.Sprint(i), IP: fmt.Sprint(i)}, 0)
	}
	for i := range maxClaims + 10000 {
		v := fmt.Sprint(i % visitors)
		if s.visitors[v] == nil {
			continue // it would be a new one
		}
		s.apply(Event{T: start, Type: "claim", Visitor: v, IP: v, Claim: fmt.Sprint("c", i)}, 0)
		if s.visitors[v] == nil || len(s.claims) > maxClaims {
			t.Fatal("no limit, or the visitor of the request is gone", len(s.claims))
		}
	}
	n := 0
	for _, v := range s.visitors {
		n += len(v.Claims)
	}
	if n != len(s.claims) || n < maxClaims/2 {
		t.Error(n, len(s.claims))
	}
}

// Many visitors with all that is kept of each, in characters of four bytes.
func TestAHostileLogOfManyVisitors(t *testing.T) {
	dir := t.TempDir()
	p := newPanel(t, dir, filepath.Join(t.TempDir(), "mark"))
	const visitors = 200
	for v := range visitors {
		var events []Event
		for i := range maxListed {
			long := func(n int) string { return fmt.Sprintf("%02d", i) + strings.Repeat("😀", n) }
			e := Event{T: time.Now(), Visitor: fmt.Sprint(v), IP: long(100)}
			key, probe := e, e
			key.Type, key.Body = "key", long(5000)
			probe.Type, probe.UA, probe.Placement, probe.Print, probe.Grant, probe.Operator, probe.Reason = "probe", long(400), long(100), long(100), long(100), long(300), long(2000)
			events = append(events, key, probe)
		}
		hostileLog(t, dir, events...)
	}
	before := heap()
	p.catchUp()
	if used := (heap() - before) / visitors; used > 32<<10 {
		t.Errorf("%.0f KB for each visitor", used/(1<<10))
	}
	if v := p.visitors["7"]; len(p.visitors) != visitors || len(v.SSHKeys) != maxListed || !utf8.ValidString(v.SSHKeys[0]+v.UAs[0]) {
		t.Error("not all is kept, or it is cut within a character")
	}
	runtime.KeepAlive(p)
}

// The log on disk has the whole lines, so what is read back needs a limit too.
func TestAHostileVisitHasASmallPage(t *testing.T) {
	dir := t.TempDir()
	p := newPanel(t, dir, filepath.Join(t.TempDir(), "mark"))
	name := games.Specs[0].Name
	events := []Event{{T: time.Now(), Type: "claim", Visitor: "v", Claim: "c", Seed: 7, Prize: "aws"}}
	for i := range 90 {
		e := Event{T: time.Now(), Type: "answer", Visitor: "v", Body: strings.Repeat("\n", 60<<10)}
		if i%2 == 0 {
			e.Type, e.Claim, e.Cabinet, e.Body, e.Moves = "moves", "c", name, "", []string{strings.Repeat("x", 120<<10)}
		}
		events = append(events, e)
	}
	hostileLog(t, dir, events...)
	p.catchUp()
	for _, path := range []string{"/api/visit/v", "/api/replay/c/" + name} {
		if code, body := p.get(path); code != 200 || len(body) > 3<<20 {
			t.Error(path, code, len(body))
		}
	}
}

// write cannot tell a page from what a visitor put into it, so this looks at the pages.
func TestNoPageRepeatsHTMLOfAVisitor(t *testing.T) {
	r := newRig(t, 1<<22)
	const bad = `"><script>alert(1)</script>`
	q := url.QueryEscape(bad)
	seen := 0
	for _, path := range []string{"/", "/admin", "/login", "/wp-login.php", "/phpmyadmin/", "/recovery", "/recovery/db-primary", "/recovery/handbook", "/recovery/standby",
		"/recovery/claims/" + q, "/wiki", "/wiki/search", "/wiki/pages/" + q, "/wiki/spaces/" + q, "/shell.php", "/fetch", "/" + q, "/index.php/" + q, "/cgi-bin/" + q} {
		for _, name := range []string{"q", "cmd", "x", "url", "file", "next", "user", "p", "id"} {
			req := httptest.NewRequest("GET", path+"?"+name+"="+q, nil)
			req.RemoteAddr, req.Host = "192.0.2.1:1", "trap.example"+bad
			for _, header := range []string{"X-Forwarded-Host", "X-Forwarded-Proto", "User-Agent", "Referer", "Cookie"} {
				req.Header.Set(header, bad)
			}
			w := httptest.NewRecorder()
			r.srv.limiter.m = nil
			r.h.ServeHTTP(w, req)
			if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
				continue
			}
			seen++
			if strings.Contains(w.Body.String(), "<script>alert") {
				t.Fatalf("%s with %s repeats HTML", path, name)
			}
		}
	}
	if seen < 50 {
		t.Errorf("only %d pages", seen)
	}
}
