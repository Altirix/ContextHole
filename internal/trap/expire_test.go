package trap

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// expireOld fills a log, prepares it, and checks that nothing changes when old events are to be
// deleted: the trap writes on in its log, and no half of a new one is left behind.
func expireOld(t *testing.T, prepare func(r *rig, file string) (logAt string)) error {
	t.Helper()
	r := newRig(t, 1<<22)
	add := func(day int) {
		if err := r.store.record(Event{T: start.AddDate(0, 0, day), Type: "probe", Visitor: fmt.Sprintf("v%02d", day), IP: fmt.Sprintf("192.0.2.1%02d", day), Path: "/"}); err != nil {
			t.Fatal(err)
		}
	}
	for day := range 20 {
		add(day)
	}
	file := prepare(r, filepath.Join(r.dir, "events.jsonl"))
	before, size := readFile(t, file), r.store.size
	n, err := r.store.Expire(start.AddDate(0, 0, 10))
	if info, err := os.Stat(filepath.Join(r.dir, "events.jsonl.tmp")); err == nil && !info.IsDir() {
		t.Error("a copy was left behind")
	}
	if n != 0 || len(r.store.visitors) != 20 || r.store.size != size || readFile(t, file) != before {
		t.Errorf("something changed, and it says that it deleted %d", n)
	}
	add(21)
	if after := readFile(t, file); !strings.HasPrefix(after, before) || !strings.Contains(after[len(before):], `"v21"`) || r.store.size != int64(len(after)) {
		t.Error("the trap does not write on in its log")
	}
	return err
}

func TestExpireFindsNothingToDelete(t *testing.T) {
	if err := expireOld(t, func(r *rig, file string) string {
		for _, v := range r.store.visitors {
			v.Claims, v.Last = []string{"c"}, start.AddDate(0, 0, 10) // so all of them are kept whole
		}
		return file
	}); err != nil {
		t.Error(err)
	}
}

func TestExpireStopsAtADamagedLine(t *testing.T) {
	if err := expireOld(t, func(_ *rig, file string) string {
		first, rest, _ := strings.Cut(readFile(t, file), "\n")
		if err := os.WriteFile(file, []byte(first+"\nX"+rest[1:]), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}); err == nil || !strings.Contains(err.Error(), "character 'X'") {
		t.Error(err)
	}
}

func TestExpireHasNoPlaceForTheNewLog(t *testing.T) {
	if err := expireOld(t, func(_ *rig, file string) string {
		if err := os.MkdirAll(file+".tmp/taken", 0o700); err != nil {
			t.Fatal(err)
		}
		return file
	}); err == nil || !strings.Contains(err.Error(), "events.jsonl.tmp") {
		t.Error(err)
	}
}

func TestExpireCannotReplaceTheLog(t *testing.T) {
	if err := expireOld(t, func(_ *rig, file string) string {
		if err := os.Rename(file, file+".old"); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(file+"/taken", 0o700); err != nil {
			t.Fatal(err)
		}
		return file + ".old"
	}); err == nil || !strings.HasPrefix(err.Error(), "rename ") {
		t.Error(err)
	}
}

// A player whose events were just left out of the new log comes back before it is in place.
func TestExpireWaitsForAPlayerThatComesBack(t *testing.T) {
	r := newRig(t, 1<<22)
	add := func(day int) {
		if err := r.store.record(Event{T: start.AddDate(0, 0, day), Type: "claim", Visitor: "player", IP: "192.0.2.1", Claim: fmt.Sprint("c", day)}); err != nil {
			t.Error(err)
		}
	}
	add(0)
	r.store.mu.Lock() // so that both queue up, and the player comes while the log is read
	type result struct {
		n   int
		err error
	}
	expired, back := make(chan result), make(chan bool)
	go func() {
		n, err := r.store.Expire(start.AddDate(0, 0, 10))
		expired <- result{n, err}
	}()
	time.Sleep(50 * time.Millisecond)
	go func() {
		r.store.mu.Lock()
		add(20)
		r.store.mu.Unlock()
		close(back)
	}()
	time.Sleep(50 * time.Millisecond)
	r.store.mu.Unlock()
	got := <-expired
	<-back
	if got.n != 0 || got.err == nil || got.err.Error() != alias("player")+" came back meanwhile, so the next day has to do it" {
		t.Errorf("%+v", got)
	}
	if log := r.logged(); len(log) != 2 || len(r.store.claims) != 2 {
		t.Errorf("%d events and %d claims are left", len(log), len(r.store.claims))
	}
	if _, err := os.Stat(filepath.Join(r.dir, "events.jsonl.tmp")); err == nil {
		t.Error("a copy was left behind")
	}
}

func readFile(t *testing.T, file string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(file))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
