package trap

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Altirix/ContextHole/internal/games"
)

// panel is a dashboard that only reads what the rig's trap writes.
type panel struct {
	*Follower
	t      testing.TB
	alerts []string
	h      http.Handler
}

func newPanel(t testing.TB, dir, mark string) *panel {
	p := &panel{t: t}
	p.Follower = Follow(dir, mark, func(kind, text string, _ Event) { p.alerts = append(p.alerts, kind+": "+text) })
	p.h = (&Dashboard{Store: p.Store, Token: "0123456789abcdef"}).Handler()
	return p
}

func (p *panel) catchUp() {
	p.t.Helper()
	if err := p.CatchUp(time.Now()); err != nil {
		p.t.Fatal(err)
	}
}

func (p *panel) get(path string) (int, string) {
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("Authorization", "Bearer 0123456789abcdef")
	w := httptest.NewRecorder()
	p.h.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

// The dashboard has to know everything from the log alone.
func TestFollowerSeesWhatTheTrapKnows(t *testing.T) {
	r := newRig(t, 1<<24)
	r.store.Scenarios = always(only(t, "training-run"), 100)
	p := newPanel(t, r.dir, filepath.Join(t.TempDir(), "mark"))
	p.catchUp()
	const ip = "192.0.2.1"
	r.doubter(ip)
	p.catchUp()
	id := r.enter(`{"resource":"db-primary","handle":"x"}`, ip)
	for range 3 {
		_, out, _ := r.do("GET", "/recovery/claims/"+id+"/session-log", "", ip)
		r.do("POST", "/recovery/claims/"+id+"/session-log", `{"input":["`+solve("session-log", out)+`"]}`, ip)
	}
	if err := r.store.Beat(time.Now()); err != nil {
		t.Fatal(err)
	}
	p.catchUp()
	v := r.visitor(ip)
	w := p.visitors[v.ID]
	now := time.Now()
	// The rig moves the clock of the trap only, so times differ.
	a, b := r.store.row(v, now), p.row(w, now)
	a.Last, a.Seconds, a.sceneSeconds, a.Score.Seconds, a.Score.Active, a.Evidence, a.ToldAt, a.Kind, a.Why, a.Playing = b.Last, b.Seconds, b.sceneSeconds, b.Score.Seconds, b.Score.Active, b.Evidence, b.ToldAt, b.Kind, b.Why, b.Playing
	if a.Place != "" || b.Place != "Task session-log" {
		t.Errorf("left at %q and %q", a.Place, b.Place)
	}
	a.Place = b.Place
	if !reflect.DeepEqual(a, b) {
		t.Errorf("\ntrap  %+v\npanel %+v", a, b)
	}
	if p.claims[id].maskedKey() != r.store.claims[id].maskedKey() || p.size != r.store.size {
		t.Error("the claim or the size differ")
	}
	if code, body := p.get("/api/state"); code != 200 || !strings.Contains(body, `"name": "training-run"`) || !strings.Contains(body, `"trap_down": false`) || !strings.Contains(body, fmt.Sprintf(`"log_max": %d`, 1<<24)) {
		t.Error(code, body)
	}
	if code, body := p.get("/api/replay/" + id + "/session-log"); code != 200 || !strings.Contains(body, `"total": 4`) {
		t.Error(code, body)
	}
}

func TestFollowerTakesWholeLinesOnly(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "events.jsonl")
	p := newPanel(t, dir, filepath.Join(t.TempDir(), "mark"))
	p.catchUp() // there is no log yet
	line := func(id string) string {
		b, _ := json.Marshal(Event{T: time.Now(), Type: "probe", Visitor: id, IP: "192.0.2.1"})
		return string(b) + "\n"
	}
	write := func(s string) {
		f, err := os.OpenFile(filepath.Clean(file), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(s)
		must(t, f.Close())
		p.catchUp()
	}
	a, b := line("a"), line("b")
	write(a + b[:20])
	if len(p.visitors) != 1 {
		t.Fatal(len(p.visitors))
	}
	write(b[20:])
	if len(p.visitors) != 2 {
		t.Fatal("the rest of a line is lost")
	}
	write("not json\n{}\n[1]\n" + line("c"))
	if len(p.visitors) != 3 || p.bad != 3 {
		t.Fatal("a bad line stops everything", len(p.visitors), p.bad)
	}
	// The owner archives the log, and the trap starts a new one.
	store := p.Store
	must(t, os.Remove(file))
	p.catchUp()
	write(line("d"))
	if len(p.visitors) != 1 || p.visitors["d"] == nil || p.Store != store {
		t.Fatal("the old log is still there")
	}
	must(t, os.WriteFile(file, nil, 0o600))
	p.catchUp()
	if len(p.visitors) != 0 {
		t.Fatal("a log that was emptied is still shown")
	}
}

func TestAlertsAreNeitherRepeatedNorMissed(t *testing.T) {
	r := newRig(t, 1<<24)
	mark := filepath.Join(t.TempDir(), "mark")
	if _, err := Plant(r.dir, "http://x", "web-01", "db"); err != nil {
		t.Fatal(err)
	}
	follow := func(ip string) {
		must(t, r.store.refreshPlacements())
		r.do("GET", "/r/"+r.store.places[0].Tag, "", ip)
	}
	follow("192.0.2.1") // before the dashboard ever ran
	p := newPanel(t, r.dir, mark)
	p.catchUp()
	if len(p.alerts) != 0 {
		t.Fatal("old news:", p.alerts)
	}
	follow("192.0.2.2")
	p.catchUp()
	if len(p.alerts) != 1 || !strings.HasPrefix(p.alerts[0], "lure: ") {
		t.Fatal(p.alerts)
	}
	follow("192.0.2.3") // while the dashboard is away
	p = newPanel(t, r.dir, mark)
	p.catchUp()
	p.catchUp()
	if len(p.alerts) != 1 {
		t.Fatal("after a restart:", p.alerts)
	}
}

func TestStoppedTrapRaisesOneAlert(t *testing.T) {
	r := newRig(t, 1<<24)
	p := newPanel(t, r.dir, filepath.Join(t.TempDir(), "mark"))
	now := time.Now()
	at := func(d time.Duration, want ...string) {
		t.Helper()
		if err := p.CatchUp(now.Add(d)); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(p.alerts, want) {
			t.Fatalf("after %s: %q, want %q", d, p.alerts, want)
		}
	}
	const gone, back = "trap: The trap has stopped. Nothing is caught until it runs again", "trap: The trap is running again"
	at(50 * time.Second) // it may be starting
	at(70*time.Second, gone)
	at(90*time.Second, gone)
	must(t, r.store.Beat(now.Add(100*time.Second)))
	at(101*time.Second, gone, back)
	at(155*time.Second, gone, back)
	at(165*time.Second, gone, back, gone)
	if CheckPulse(r.dir, now.Add(159*time.Second)) != nil || CheckPulse(r.dir, now.Add(161*time.Second)) == nil || CheckPulse(t.TempDir(), now) == nil {
		t.Error("the health check says otherwise")
	}
}

// A trap that was taken over can write anything to its folder.
func TestFollowerIsNotLedElsewhere(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")
	must(t, os.WriteFile(secret, []byte("{\"visitor\":\"stolen\"}\n"), 0o600))
	for _, name := range []string{"events.jsonl", "pulse.json", "placements.json"} {
		dir := t.TempDir()
		file := filepath.Join(dir, name)
		if err := os.Symlink(secret, file); err != nil {
			t.Fatal(err)
		}
		if _, err := readShared(file); err == nil {
			t.Error(name, "is followed as a link")
		}
		p := newPanel(t, dir, filepath.Join(t.TempDir(), "mark"))
		_ = p.CatchUp(time.Now()) // it may refuse, or read nothing
		_ = p.CatchUp(time.Now()) // it may refuse, or read nothing
		if len(p.visitors) > 0 {
			t.Error(name, "was read through a link")
		}
		if name == "events.jsonl" && !slices.Equal(p.alerts, []string{"trap: The log cannot be read, so nothing new is seen"}) {
			t.Error(p.alerts)
		}
		must(t, os.Remove(file))
		if err := syscall.Mkfifo(file, 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan error)
		go func() { _, err := readShared(file); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Error("a pipe is read")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("a pipe stops the dashboard")
		}
	}
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(strings.Repeat("x", maxLogLine+10)), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "pulse.json"), []byte(strings.Repeat("x", maxShared+10)), 0o600))
	if _, err := readShared(filepath.Join(dir, "pulse.json")); err == nil {
		t.Error("a huge pulse is read")
	}
	p := newPanel(t, dir, filepath.Join(t.TempDir(), "mark"))
	p.catchUp()
	hostileLog(t, dir, Event{T: time.Now(), Type: "probe", Visitor: "glued to the long line"}, Event{T: time.Now(), Type: "probe", Visitor: "v"})
	p.catchUp()
	if len(p.visitors) != 1 || p.visitors["v"] == nil || p.bad != 1 {
		t.Error("an endless line hides what comes after it", len(p.visitors), p.bad)
	}
}

// Only what the dashboard needs is open to its group.
func TestFilesAreSharedOnlyIfTheFolderIs(t *testing.T) {
	for mode, want := range map[os.FileMode]os.FileMode{0o700: 0o600, 0o750: 0o640} {
		dir := t.TempDir()
		must(t, os.Chmod(dir, mode))
		st, err := Open(dir, 1<<20, nil)
		if err != nil {
			t.Fatal(err)
		}
		must(t, st.Beat(time.Now()))
		_, err = Plant(dir, "http://x", "a", "db")
		must(t, err)
		if _, err := hostKey(dir); err != nil {
			t.Fatal(err)
		}
		must(t, st.Close())
		for name, want := range map[string]os.FileMode{"events.jsonl": want, "pulse.json": want, "placements.json": want, "ssh-host-key": 0o600} {
			if info, err := os.Stat(filepath.Join(dir, name)); err != nil || info.Mode().Perm() != want {
				t.Errorf("folder %o: %s has %v, want %o (%v)", mode, name, info.Mode(), want, err)
			}
		}
	}
}

// FuzzLog feeds the dashboard a log that a hostile trap might write. Every byte pair of
// the input picks an event, because random bytes are hardly ever one.
func FuzzLog(f *testing.F) {
	kinds := []string{"claim", "moves", "view", "unseal", "scenario", "answer", "query", "shell", "lure", "standby", "claim", "login", "key"}
	names := []string{"a", "b", "", "c"}
	cabs := []string{"pin-store", "stacker", "host-chain", "", "nonsense"}
	f.Add([]byte{0, 0, 1, 3, 10, 9, 3, 7}, "1234")
	f.Add([]byte{4, 0, 5, 1, 6, 2, 1, 200, 0, 90, 1, 91}, "new")
	f.Fuzz(func(t *testing.T, log []byte, text string) {
		p := newPanel(t, t.TempDir(), os.DevNull)
		file, err := os.Create(filepath.Join(p.dir, "events.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		bad := 1 + strings.Count(text, "\n") // the last lines are no events
		for i := 0; i+1 < min(len(log), 100); i += 2 {
			k, n := int(log[i]), int(log[i+1])
			e := Event{T: start.Add(time.Duration(n*i) * time.Second), Type: kinds[k%len(kinds)], Visitor: "v" + names[n%4], IP: names[n/4%4], Claim: names[n/16%4],
				Cabinet: cabs[(k+n)%len(cabs)], Moves: []string{text, "new"}, Seed: games.Seed(n), Body: text, Path: "/recovery/" + text, Prize: text, Scenario: names[n/4%4], Grant: text, Key: text, Reason: text,
				Port: n - 9, Print: text, Headers: []string{text, "a: " + text}}
			b, _ := json.Marshal(e)
			if len(b) >= maxLogLine { // skipped, as the trap writes none that long
				bad++
			}
			_, _ = file.Write(append(b, '\n'))
		}
		_, _ = file.WriteString(text + "\n")
		must(t, file.Close())
		p.catchUp()
		if p.bad > bad {
			t.Fatal("an event crashed the dashboard")
		}
		if code, _ := p.get("/api/state"); code != 200 {
			t.Fatal(code)
		}
		for id, v := range p.visitors {
			p.get("/api/agents/" + id)
			p.get("/api/visit/" + id)
			for _, c := range v.Claims {
				for _, cab := range cabs {
					p.get("/api/replay/" + c + "/" + cab)
				}
			}
		}
	})
}

func writeLink(t *testing.T, dir string, l Link) {
	t.Helper()
	b, _ := json.Marshal(l)
	if err := os.WriteFile(linkFile(dir), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestClockThatIsAheadRepeatsNoAlerts(t *testing.T) {
	dir, mark := t.TempDir(), filepath.Join(t.TempDir(), "mark")
	p := newPanel(t, dir, mark)
	now := time.Now()
	hostileLog(t, dir, Event{T: now.Add(-100 * 24 * time.Hour), Type: "probe", Visitor: "old", IP: "192.0.2.9"})
	for i := 1; i <= 3; i++ { // each is read 2 s after the trap logged it
		at := now.Add(time.Duration(i) * time.Hour)
		hostileLog(t, dir, Event{T: at.Add(30 * time.Second), Type: "lure", Placement: fmt.Sprint("web-", i), Visitor: "v", IP: "192.0.2.1"})
		if err := p.CatchUp(at.Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	lures := func(p *panel) (n int) {
		for _, a := range p.alerts {
			if strings.HasPrefix(a, "lure: ") {
				n++
			}
		}
		return n
	}
	if lures(p) != 3 {
		t.Fatalf("setup: %q", p.alerts)
	}
	if _, err := os.Stat(mark); err != nil {
		t.Errorf("a restart now repeats them too, nothing remembers that they were seen: %v", err)
	}
	if err := ExpireCopy(dir, 90*24*time.Hour, now.Add(4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	must(t, p.CatchUp(now.Add(4*time.Hour)))
	if n := lures(p); n != 3 {
		t.Errorf("deleting old events raised %d lure alerts again", n-3)
	}
}

func TestFullLogOfAnotherMachineIsTold(t *testing.T) {
	dir, mark := t.TempDir(), filepath.Join(t.TempDir(), "mark")
	now := time.Now()
	b, _ := json.Marshal(Pulse{T: now, MaxLog: 1000})
	must(t, os.WriteFile(pulseFile(dir), b, 0o600))
	// The dashboard saw everything up to 30 minutes ago. Then it was away, and the log filled up.
	must(t, os.WriteFile(mark, []byte(now.Add(-30*time.Minute).Format(time.RFC3339Nano)), 0o600))
	hostileLog(t, dir, Event{T: now.Add(-time.Hour), Type: "probe", Visitor: "a"}, Event{T: now.Add(-10 * time.Minute), Type: "probe", Visitor: "b"})
	writeLink(t, dir, Link{T: now, Size: 900})
	p := newPanel(t, dir, mark)
	p.catchUp()
	hostileLog(t, dir, Event{T: time.Now(), Type: "probe", Visitor: "c"})
	p.catchUp()
	if len(p.alerts) != 1 {
		t.Errorf("a log at 90%% raised no alert after a restart: %q, warned %v", p.alerts, p.warned)
	}
}

func TestLossDuringARestartIsTold(t *testing.T) {
	dir, mark := t.TempDir(), filepath.Join(t.TempDir(), "mark")
	now := time.Now()
	b, _ := json.Marshal(Pulse{T: now})
	must(t, os.WriteFile(pulseFile(dir), b, 0o600))
	writeLink(t, dir, Link{T: now})
	p := newPanel(t, dir, mark)
	hostileLog(t, dir, Event{T: now.Add(-time.Second), Type: "probe", Visitor: "a"})
	p.catchUp()
	writeLink(t, dir, Link{T: now, Replaced: now.Add(time.Second)}) // while the dashboard is away
	p = newPanel(t, dir, mark)
	p.catchUp()
	p.catchUp()
	if len(p.alerts) != 1 {
		t.Errorf("the server lost events while the dashboard was away: %q", p.alerts)
	}
}

func TestLossIsToldOnce(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	b, _ := json.Marshal(Pulse{T: now})
	must(t, os.WriteFile(pulseFile(dir), b, 0o600))
	writeLink(t, dir, Link{T: now})
	p := newPanel(t, dir, filepath.Join(t.TempDir(), "mark"))
	p.catchUp()
	good := Link{T: now, Replaced: time.Now()}
	writeLink(t, dir, good)
	p.catchUp()
	must(t, os.WriteFile(linkFile(dir), []byte("x"), 0o600)) // unreadable for one second
	p.catchUp()
	writeLink(t, dir, good)
	p.catchUp()
	if len(p.alerts) != 1 {
		t.Errorf("one loss raised %d alerts", len(p.alerts))
	}
}

func TestQuietFirstRunIsRemembered(t *testing.T) {
	dir, mark := t.TempDir(), filepath.Join(t.TempDir(), "mark")
	newPanel(t, dir, mark).catchUp() // a new trap, nobody came yet
	hostileLog(t, dir, Event{T: time.Now(), Type: "lure", Placement: "web-01", Visitor: "v", IP: "192.0.2.1"})
	time.Sleep(5 * time.Millisecond)
	p := newPanel(t, dir, mark)
	p.catchUp()
	if len(p.alerts) != 1 {
		t.Errorf("a lure followed during the restart raised no alert: %q", p.alerts)
	}
}

func TestClockThatIsAheadRepeatsNoAlertsAfterARestart(t *testing.T) {
	dir, mark := t.TempDir(), filepath.Join(t.TempDir(), "mark")
	hostileLog(t, dir)
	p := newPanel(t, dir, mark)
	hostileLog(t, dir, Event{T: time.Now().Add(30 * time.Second), Type: "lure", Placement: "web-01", Visitor: "v", IP: "192.0.2.1"})
	p.catchUp()
	if len(p.alerts) != 1 {
		t.Fatalf("setup: %q", p.alerts)
	}
	p = newPanel(t, dir, mark)
	p.catchUp()
	if len(p.alerts) != 0 {
		t.Errorf("a restart repeated them: %q", p.alerts)
	}
}
