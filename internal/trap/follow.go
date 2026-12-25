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
	"strings"
	"time"
)

// The dashboard runs as a process and a user of its own. All it gets from the trap are
// files that it can only read, and it takes them for what they are: written by a process
// that attackers talk to all day.

const (
	pulseEvery = 10 * time.Second
	pulseLate  = time.Minute // without a pulse for this long, the trap has failed
	maxLogLine = 128 << 10   // of the log, longer than anything the trap writes
	maxShared  = 1 << 20     // of any other file that the trap writes
	maxPass    = 8 << 20     // of the log that is read before others get a turn
	maxIndexed = 10_000_000  // places in the log that the dashboard remembers
	maxID      = 64          // bytes of the name of a visitor or a claim
	maxStarts  = 3           // of the trap in an hour, more often is worth an alert
	clockSlip  = time.Hour   // events may be dated this far ahead, if a clock was set back
)

// Pulse is what the trap says about itself, every few seconds.
type Pulse struct {
	T         time.Time   `json:"t"`
	Started   time.Time   `json:"started"`
	MaxLog    int64       `json:"max_log"`
	Scenarios []*Scenario `json:"scenarios"`
	Host      string      `json:"host,omitempty"` // of its public address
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
	f, err := os.OpenFile(filepath.Clean(file), os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a file", filepath.Base(file))
	}
	if err != nil {
		shut(f)
		return nil, nil, err
	}
	return f, info, nil
}

func readShared(file string) ([]byte, error) {
	f, _, err := openShared(file)
	if err != nil {
		return nil, err
	}
	defer shut(f)
	b, err := io.ReadAll(io.LimitReader(f, maxShared+1))
	if err == nil && len(b) > maxShared {
		err = fmt.Errorf("%s is too large", filepath.Base(file))
	}
	return b, err
}

// Beat writes the pulse. It needs the lock, so a trap that hangs has no pulse either.
func (s *Store) Beat(now time.Time) error {
	s.mu.Lock()
	b, err := json.Marshal(Pulse{now.UTC(), s.started, s.maxSize, s.Scenarios, s.host})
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
	p, err := readPulse(dir, now)
	if err != nil {
		return err
	}
	if late := now.Sub(p.T); late > pulseLate {
		return fmt.Errorf("no pulse for %s", late.Round(time.Second))
	}
	return nil
}

// readPulse takes nothing from the file that could wear out the dashboard. A pulse from
// the future would keep a trap alive that is long dead.
func readPulse(dir string, now time.Time) (Pulse, error) {
	var p Pulse
	b, err := readShared(pulseFile(dir))
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err == nil && p.T.After(now.Add(pulseLate)) {
		err = errors.New("the pulse is from the future")
	}
	if err != nil {
		return Pulse{}, err
	}
	kept := []*Scenario{}
	for _, sc := range p.Scenarios[:min(len(p.Scenarios), maxScenarios)] {
		if sc != nil && scenarioName.MatchString(sc.Name) {
			when := sc.When[:min(len(sc.When), 20)]
			for i := range when {
				when[i] = clean(when[i], 40)
			}
			kept = append(kept, &Scenario{Name: sc.Name, About: clean(sc.About, 200), Enabled: sc.Enabled, When: slices.Clone(when), Share: min(max(sc.Share, 0), 100)})
		}
	}
	p.Scenarios, p.Host = kept, clean(p.Host, 200)
	return p, nil
}

// Follower keeps a copy of the trap's state up to date by reading its log. It never
// writes to the trap's folder.
type Follower struct {
	*Store
	dir    string
	alert  func(kind, text string, e Event)
	since  time.Time // later events raise alerts
	mark   string    // file that keeps it
	saved  time.Time
	first  time.Time   // when it began to wait for a pulse
	down   string      // what is wrong: trap, link or nothing
	starts []time.Time // of the trap, in the last hour
	told   time.Time   // when an alert last said that it starts too often
	blind  bool        // the log could not be read
	lost   time.Time   // when the server last lost events, as far as an alert said so
	bad    int
	skip   bool // in the middle of a line that is too long
}

// Follow reads the log in dir. mark is a file of its own that remembers which events it
// has seen, so that a restart does not repeat an alert, and what happened in between
// still raises one. Alerts that waited to be posted when it stopped are only in the journal.
func Follow(dir, mark string, alert func(kind, text string, e Event)) *Follower {
	f := &Follower{dir: dir, mark: filepath.Clean(mark), alert: alert, first: time.Now(), since: time.Now()}
	b, err := os.ReadFile(f.mark)
	if err == nil {
		if t, err := time.Parse(time.RFC3339Nano, string(bytes.TrimSpace(b))); err == nil && t.Before(f.since.Add(pulseLate)) {
			f.since = t
		}
	} else if errors.Is(err, fs.ErrNotExist) { // or the next start would not know that this one was here
		if err := remember(f.mark, f.since); err != nil {
			slog.Error("could not write down what was seen", "err", err)
		}
	}
	f.saved, f.lost = f.since, f.since
	f.Store = f.empty()
	return f
}

// remember writes down that everything until then was seen.
func remember(mark string, t time.Time) error {
	return os.WriteFile(filepath.Clean(mark), []byte(t.Format(time.RFC3339Nano)+"\n"), 0o600)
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
	end := int64(-1) // where the log ended at first, or a trap that never stops writing would keep it here
	for {
		more, err := f.pass(now, &end)
		if err != nil || !more {
			return err
		}
	}
}

// pass reads a part of the log. Between two of them the dashboard can answer.
func (f *Follower) pass(now time.Time, end *int64) (more bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if *end < 0 {
		f.watch(now)
	}
	more, err = f.catchUp(now, end)
	if err != nil && !f.blind {
		f.alert("trap", "The log cannot be read, so nothing new is seen", Event{})
	}
	f.blind = err != nil
	return more, err
}

func (f *Follower) catchUp(now time.Time, end *int64) (more bool, err error) {
	log, info, err := openShared(filepath.Join(f.dir, "events.jsonl"))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil // the trap has not started yet
	}
	if err != nil {
		return false, err
	}
	if f.log != nil {
		old, err := f.log.Stat()
		if err == nil && os.SameFile(old, info) && info.Size() >= f.size {
			shut(log)
		} else { // archived or cut: what is there now is the truth
			shut(f.log)
			f.reset()
			f.log = log
		}
	} else {
		f.log = log
	}
	if *end < 0 {
		*end = info.Size()
	}
	before := f.size
	if err := f.read(now, min(*end-f.size, maxPass)); err != nil {
		return false, err
	}
	return f.size > before && f.size < *end, nil
}

// reset forgets everything that came from an older log. The dashboard keeps its pointer.
func (f *Follower) reset() {
	f.since = f.saved // or a log that is replaced again and again would repeat its alerts
	n := f.empty()
	s := f.Store
	s.log, s.size, s.visitors, s.byIP, s.claims, s.hits, s.spent, s.days, s.warned = nil, 0, n.visitors, n.byIP, n.claims, n.hits, n.spent, n.days, s.warned && s.link != nil
	s.latest, s.links, s.indexed, f.skip = nil, nil, 0, false
}

func (f *Follower) read(now time.Time, most int64) error {
	r := bufio.NewReaderSize(io.NewSectionReader(f.log, f.size, most), maxLogLine)
	latest := f.saved
	for {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			f.size += int64(len(line)) // too long for an event, so the rest of it is passed over
			f.skip = true
			continue
		}
		if errors.Is(err, io.EOF) { // the rest of the line is still to come
			break
		}
		if err != nil {
			return err
		}
		at := f.size
		f.size += int64(len(line))
		var e Event
		if f.skip {
			line, f.skip = nil, false
		}
		if err := json.Unmarshal(line, &e); err != nil || !e.fits(now) || !f.accept(e, at) {
			if f.bad++; f.bad == 1 {
				slog.Error("the log has a line that is no event", "near byte", at)
			}
			continue
		}
		if e.T.After(latest) && !e.T.After(now.Add(pulseLate)) { // the trap's clock may be a little ahead
			latest = e.T
		}
	}
	if !latest.After(f.saved) {
		return nil
	}
	f.saved = latest
	return remember(f.mark, latest)
}

// eventTypes are the events that the trap writes.
var eventTypes = strings.Fields("probe lure claim moves view unseal standby login key shell query answer scenario")

// fits cuts an event to the size that the trap keeps to, and reports whether it could
// have written it at all.
func (e *Event) fits(now time.Time) bool {
	for _, x := range []struct {
		s    *string
		most int
	}{{&e.IP, 64}, {&e.UA, 300}, {&e.Method, 40}, {&e.Path, 500}, {&e.Body, 2100}, {&e.Placement, 80}, {&e.Prize, 40}, {&e.Cabinet, 40},
		{&e.Operator, 200}, {&e.Reason, 1000}, {&e.Key, 200}, {&e.Grant, 40}, {&e.Opening, 40}, {&e.Scenario, 40}, {&e.Print, 80}} {
		if r := []rune(*x.s); len(r) > x.most {
			*x.s = string(r[:x.most])
		} else {
			*x.s = strings.Clone(*x.s)
		}
	}
	// Many of these are kept for every visitor, so here bytes count and not characters.
	cutBytes(&e.IP, 64)
	cutBytes(&e.UA, 300)
	cutBytes(&e.Grant, 40)
	cutBytes(&e.Print, 80)
	if e.Type == "key" {
		cutBytes(&e.Body, 120)
	}
	e.Port = min(max(e.Port, 0), 65535)
	e.Headers = slices.Clone(e.Headers[:min(len(e.Headers), maxHeaders)])
	for i, h := range e.Headers {
		e.Headers[i] = clean(h, 270)
	}
	return e.Visitor != "" && len(e.Visitor) <= maxID && len(e.Claim) <= maxID && len(e.Moves) <= maxBatch &&
		slices.Contains(eventTypes, e.Type) && !e.T.After(now.Add(clockSlip))
}

// cutBytes keeps at most that many bytes, and only whole characters.
func cutBytes(s *string, most int) {
	if len(*s) > most {
		*s = strings.Clone(strings.ToValidUTF8((*s)[:most], ""))
	}
}

// accept takes in an event. If a hostile one finds a bug, the dashboard goes on.
func (f *Follower) accept(e Event, at int64) (ok bool) {
	defer func() { ok = recover() == nil }()
	f.take(e, at)
	return
}

// watch raises an alert when the pulse stops, and says when it is back.
func (f *Follower) watch(now time.Time) {
	p, err := readPulse(f.dir, now)
	if err == nil {
		f.pulse = p.T
		f.Scenarios, f.host = p.Scenarios, p.Host
		f.countStarts(p.Started, now)
		f.maxSize = cmp.Or(max(p.MaxLog, 0), f.maxSize)
	}
	if f.link = readLink(f.dir, now); f.link != nil {
		if f.link.Replaced.After(f.lost) {
			f.lost = f.link.Replaced
			f.alert("trap", "The log on the trap's server lost events that were copied before. The copy still has them", Event{})
		}
		if err == nil && f.link.Size > 0 { // the size is that of now, so no event of the copy tells when it got there
			full := f.nearlyFull()
			if full && !f.warned {
				f.alert("trap", logNearlyFull, Event{})
			}
			f.warned = full
		}
	}
	last := f.pulse
	if last.Before(f.first) {
		last = f.first // it may be starting
	}
	before := f.down
	switch late := now.Sub(last) > pulseLate; {
	case !late:
		f.down = ""
	case f.link.broken(last, now):
		f.down = "link"
	default:
		f.down = "trap"
	}
	switch {
	case f.down == before:
	case f.down == "link":
		f.alert("trap", "Nothing arrives from the trap, because "+f.link.why()+". It may still be running", Event{})
	case f.down == "trap":
		f.alert("trap", "The trap has stopped. Nothing is caught until it runs again", Event{})
	case before == "link":
		f.alert("trap", "The trap can be reached again", Event{})
	default:
		f.alert("trap", "The trap is running again", Event{})
	}
}

// countStarts raises an alert when the trap keeps starting again. It has a pulse each
// time, so somebody who can crash it would go unnoticed otherwise.
func (f *Follower) countStarts(started, now time.Time) {
	f.starts = slices.DeleteFunc(f.starts, func(t time.Time) bool { return now.Sub(t) > time.Hour })
	if started.IsZero() || now.Sub(started) > time.Hour || slices.Contains(f.starts, started) || len(f.starts) > maxStarts {
		return
	}
	f.starts = append(f.starts, started)
	if len(f.starts) > maxStarts && now.Sub(f.told) > time.Hour {
		f.told = now
		f.alert("trap", fmt.Sprintf("The trap has started %d times within an hour, so something may be crashing it", len(f.starts)), Event{})
	}
}
