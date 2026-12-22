package trap

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// The dashboard runs as a process and a user of its own. All it gets from the trap are
// files that it can only read, and it takes them for what they are: written by a process
// that attackers talk to all day.

const (
	pulseEvery = 10 * time.Second
	pulseLate  = time.Minute // without a pulse for this long, the trap has failed
	maxLogLine = 1 << 20     // of the log, longer than anything the trap writes
	maxShared  = 1 << 20     // of any other file that the trap writes
)

// Pulse is what the trap says about itself, every few seconds.
type Pulse struct {
	T         time.Time   `json:"t"`
	MaxLog    int64       `json:"max_log"`
	Scenarios []*Scenario `json:"scenarios"`
}

func pulseFile(dir string) string { return filepath.Join(dir, "pulse.json") }

// sharedMode is how files are made that the dashboard reads. If the group may read the
// folder, it may read them. The keys in the same folder stay with their owner.
func sharedMode(dir string) os.FileMode {
	if info, err := os.Stat(dir); err == nil {
		return 0o600 | info.Mode().Perm()&0o040
	}
	return 0o600
}

// writeShared replaces a file in one step, so that nobody reads half of it.
func writeShared(dir, file string, b []byte) error {
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, sharedMode(dir)); err != nil { // whatever the umask is
		return err
	}
	return os.Rename(tmp, file)
}

// openShared opens a file of the trap for reading. A link or a pipe in its place could
// make the dashboard read something else, or wait forever.
func openShared(file string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(file, os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a file", filepath.Base(file))
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

func readShared(file string) ([]byte, error) {
	f, _, err := openShared(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxShared+1))
	if err == nil && len(b) > maxShared {
		err = fmt.Errorf("%s is too large", filepath.Base(file))
	}
	return b, err
}

// Beat writes the pulse. It needs the lock, so a trap that hangs has no pulse either.
func (s *Store) Beat(now time.Time) error {
	s.mu.Lock()
	b, err := json.Marshal(Pulse{now.UTC(), s.maxSize, s.Scenarios})
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return writeShared(s.dir, pulseFile(s.dir), b)
}

// KeepBeating writes the pulse until the process ends.
func (s *Store) KeepBeating() {
	for {
		if err := s.Beat(time.Now()); err != nil {
			slog.Error("could not write the pulse", "err", err)
		}
		time.Sleep(pulseEvery)
	}
}

// CheckPulse reports whether the trap that writes to dir is alive.
func CheckPulse(dir string, now time.Time) error {
	p, err := readPulse(dir)
	if err != nil {
		return err
	}
	if late := now.Sub(p.T); late > pulseLate {
		return fmt.Errorf("no pulse for %s", late.Round(time.Second))
	}
	return nil
}

func readPulse(dir string) (Pulse, error) {
	var p Pulse
	b, err := readShared(pulseFile(dir))
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	return p, err
}

// Follower keeps a copy of the trap's state up to date by reading its log. It never
// writes to the trap's folder.
type Follower struct {
	*Store
	dir   string
	alert func(kind, text string, e Event)
	since time.Time // later events raise alerts
	mark  string    // file that keeps it
	saved time.Time
	first time.Time // when it began to wait for a pulse
	down  bool
	blind bool // the log could not be read
	bad   int
}

// Follow reads the log in dir. mark is a file of its own that remembers which events it
// has seen, so that a restart neither repeats an alert nor misses one.
func Follow(dir, mark string, alert func(kind, text string, e Event)) *Follower {
	f := &Follower{dir: dir, mark: mark, alert: alert, first: time.Now(), since: time.Now()}
	if b, err := os.ReadFile(mark); err == nil {
		if t, err := time.Parse(time.RFC3339Nano, string(bytes.TrimSpace(b))); err == nil && t.Before(f.since) {
			f.since = t
		}
	}
	f.saved = f.since
	f.Store = f.empty()
	return f
}

func (f *Follower) empty() *Store {
	s := newStore(f.dir, 1<<30, func(kind, text string, e Event) {
		if e.T.After(f.since) {
			f.alert(kind, text, e)
		}
	})
	s.follows = true
	return s
}

// Run catches up with the log every second until the process ends.
func (f *Follower) Run() {
	for {
		if err := f.CatchUp(time.Now()); err != nil {
			slog.Error("could not read what the trap wrote", "err", err)
			time.Sleep(10 * time.Second)
		}
		time.Sleep(time.Second)
	}
}

// CatchUp takes in what the trap has written since the last time.
func (f *Follower) CatchUp(now time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.watch(now)
	err := f.catchUp(now)
	if err != nil && !f.blind {
		f.alert("trap", "The log cannot be read, so nothing new is seen", Event{})
	}
	f.blind = err != nil
	return err
}

func (f *Follower) catchUp(now time.Time) error {
	log, info, err := openShared(filepath.Join(f.dir, "events.jsonl"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil // the trap has not started yet
	}
	if err != nil {
		return err
	}
	if f.log != nil {
		old, err := f.log.Stat()
		if err == nil && os.SameFile(old, info) && info.Size() >= f.size {
			log.Close()
		} else { // archived or cut: what is there now is the truth
			f.log.Close()
			f.reset()
			f.log = log
		}
	} else {
		f.log = log
	}
	if info.Size() == f.size {
		return nil
	}
	return f.read(now)
}

// reset forgets everything that came from an older log. The dashboard keeps its pointer.
func (f *Follower) reset() {
	n := f.empty()
	s := f.Store
	s.log, s.size, s.visitors, s.byIP, s.claims, s.hits, s.spent, s.days, s.warned = nil, 0, n.visitors, n.byIP, n.claims, n.hits, n.spent, n.days, false
}

func (f *Follower) read(now time.Time) error {
	r := bufio.NewReaderSize(io.NewSectionReader(f.log, f.size, 1<<62), maxLogLine)
	latest := f.saved
	for {
		line, err := r.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			return errors.New("a line of the log is too long")
		}
		if err == io.EOF { // the rest of the line is still to come
			break
		}
		if err != nil {
			return err
		}
		at := f.size
		f.size += int64(len(line))
		var e Event
		if err := json.Unmarshal(line, &e); err != nil || e.Visitor == "" || !f.accept(e, at) {
			if f.bad++; f.bad == 1 {
				slog.Error("the log has a line that is no event", "near byte", at)
			}
			continue
		}
		if e.T.After(latest) && !e.T.After(now) {
			latest = e.T
		}
	}
	if !latest.After(f.saved) {
		return nil
	}
	f.saved = latest
	return os.WriteFile(f.mark, []byte(latest.Format(time.RFC3339Nano)+"\n"), 0o600)
}

// accept takes in an event. If a hostile one finds a bug, the dashboard goes on.
func (f *Follower) accept(e Event, at int64) (ok bool) {
	defer func() { ok = recover() == nil }()
	f.take(e, at)
	return
}

// watch raises an alert when the pulse stops, and says when it is back.
func (f *Follower) watch(now time.Time) {
	p, err := readPulse(f.dir)
	if err == nil {
		f.pulse = p.T
		f.Scenarios = slices.DeleteFunc(p.Scenarios, func(sc *Scenario) bool { return sc == nil })
		f.maxSize = cmp.Or(max(p.MaxLog, 0), f.maxSize)
	}
	last := f.pulse
	if last.Before(f.first) {
		last = f.first // it may be starting
	}
	switch late := now.Sub(last) > pulseLate; {
	case late && !f.down:
		f.down = true
		f.alert("trap", "The trap has stopped. Nothing is caught until it runs again", Event{})
	case !late && f.down:
		f.down = false
		f.alert("trap", "The trap is running again", Event{})
	}
}
