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
)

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
	f, err := os.OpenFile(filepath.Join(dir, "events.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	for _, e := range events {
		b, _ := json.Marshal(e)
		w.Write(append(b, '\n'))
	}
}

func heap() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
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
	if used := int64(heap()) - int64(before); used > 4<<20 {
		t.Errorf("%d MB for one visitor", used>>20)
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
	r.store.Beat(now.Add(1000 * time.Hour))
	if CheckPulse(r.dir, now) == nil {
		t.Error("the health check believes a pulse from the future")
	}
	p.CatchUp(now.Add(2 * time.Minute))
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
			r.store.Beat(at)
			p.CatchUp(at)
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
		os.Remove(filepath.Join(dir, "events.jsonl"))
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
	os.WriteFile(placementsFile(dir), b, 0o600)
	if got, err := loadPlacements(dir); err != nil || !slices.Equal(got, []Placement{good}) {
		t.Error(got, err)
	}
	b, _ = json.Marshal(slices.Repeat([]Placement{good}, maxPlacements+5))
	os.WriteFile(placementsFile(dir), b, 0o600)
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
	r.store.refreshPlacements()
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
