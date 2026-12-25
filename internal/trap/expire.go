package trap

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

// KeepTidy deletes what is older than keep from the log, once a day until the process ends.
func (s *Store) KeepTidy(keep time.Duration) {
	for {
		n, err := s.Expire(time.Now().Add(-keep))
		if err != nil {
			slog.Error("could not delete old events", "err", err)
		} else if n > 0 {
			slog.Info("deleted old events", "events", n)
		}
		time.Sleep(24 * time.Hour)
	}
}

// Expire deletes the events from before a day, and says how many. A visitor that has a
// claim or a scenario keeps all of its events until its last one is that old, or its game
// would be gone when it comes back. Of any other visitor that still comes, the first event
// stays, which says what it was shown.
//
// The lines that stay are not changed, because a copy of the log on another machine finds
// its place by them. The new log is written next to the old one while visitors go on. Only what came in
// since is copied under the lock.
func (s *Store) Expire(before time.Time) (deleted int, err error) {
	s.mu.Lock()
	if s.oldest.IsZero() || !s.oldest.Before(before) {
		s.mu.Unlock()
		return 0, nil // so there is no need to read all of it
	}
	end, old, stay, seen := s.size, s.log, map[string]bool{}, map[string]bool{}
	s.since = time.Time{}
	for id, v := range s.visitors {
		if !v.Last.Before(before) {
			seen[id] = true
			stay[id] = len(v.Claims) > 0 || v.Scenario != ""
		}
	}
	s.mu.Unlock()

	file := filepath.Join(s.dir, "events.jsonl")
	tmp, err := os.OpenFile(filepath.Clean(file+".tmp"), os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o600)
	if err != nil {
		return 0, err
	}
	defer func() {
		if err != nil || deleted == 0 {
			shut(tmp)
			_ = os.Remove(tmp.Name())
		}
	}()
	kept, err := shorten(tmp, io.NewSectionReader(old, 0, end), before, stay, seen)
	if err != nil || kept.deleted == 0 {
		return 0, err
	}
	if err := tmp.Chmod(sharedMode(s.dir)); err != nil {
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		return 0, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for id, v := range s.visitors {
		if kept.gone[id] && !stay[id] && (len(v.Claims) > 0 || v.Scenario != "") && !v.Last.Before(before) {
			return 0, fmt.Errorf("%s came back meanwhile, so the next day has to do it", v.Name)
		}
	}
	more, err := io.Copy(tmp, io.NewSectionReader(old, end, s.size-end))
	if err != nil {
		return 0, err
	}
	if err := charge(kept.spent, io.NewSectionReader(old, end, s.size-end)); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp.Name(), file); err != nil {
		return 0, err
	}
	shut(old)
	s.log, s.size, s.spent, s.warned = tmp, kept.size+more, kept.spent, s.warned && kept.size+more > s.maxSize/5*4
	if s.oldest = s.since; !kept.oldest.IsZero() {
		s.dated(kept.oldest)
	}
	s.forget(before)
	for id := range kept.gone {
		if v := s.visitors[id]; v != nil { // what was only in those events is logged once more
			v.sent, v.Prints, v.SSHKeys = nil, nil, nil
		}
	}
	return kept.deleted, nil
}

// charge counts what each address has written to a log.
func charge(spent map[string]int64, log io.Reader) error {
	r, d := bufio.NewReaderSize(log, maxLogLine), decoder{}
	for {
		line, err := nextLine(r)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		e := Event{}
		if err := d.event(line, &e); err != nil {
			return err
		}
		spent[budgetKey(e.IP)] += int64(len(line))
	}
}

// shortened is what is known of a log after the old events were left out.
type shortened struct {
	size    int64
	spent   map[string]int64
	oldest  time.Time
	deleted int
	gone    map[string]bool // visitors that lost events
}

// shorten writes the lines of a log that are not from before a day, or belong to a visitor in
// stay. Of one in seen the line with its edition stays, because only that one has it.
func shorten(to io.Writer, from io.Reader, before time.Time, stay, seen map[string]bool) (shortened, error) {
	kept := shortened{spent: map[string]int64{}, gone: map[string]bool{}}
	w, r, d := bufio.NewWriterSize(to, 1<<20), bufio.NewReaderSize(from, 1<<20), decoder{}
	began, unpaid := time.Now(), 0
	var e Event
	for {
		line, err := nextLine(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return kept, err
		}
		if unpaid += len(line); unpaid > 1<<20 { // there is no hurry, and visitors need the only core
			time.Sleep(time.Since(began))
			began, unpaid = time.Now(), 0
		}
		e = Event{}
		if err := d.event(line, &e); err != nil {
			return kept, err
		}
		if e.T.Before(before) && !stay[e.Visitor] && (e.Edition == 0 || !seen[e.Visitor]) {
			kept.gone[e.Visitor] = true
			kept.deleted++
			continue
		}
		if _, err := w.Write(line); err != nil {
			return kept, err
		}
		if kept.oldest.IsZero() || e.T.Before(kept.oldest) {
			kept.oldest = e.T
		}
		kept.size += int64(len(line))
		kept.spent[budgetKey(e.IP)] += int64(len(line))
	}
	if kept.deleted == 0 {
		return kept, nil // nobody needs the copy
	}
	return kept, w.Flush()
}

// forget drops the visitors that were last there before a day. The caller holds the lock.
func (s *Store) forget(before time.Time) {
	for id, v := range s.visitors {
		if v.Last.Before(before) {
			for _, c := range v.Claims {
				delete(s.claims, c)
			}
			delete(s.visitors, id)
		}
	}
	for key, id := range s.byIP {
		if s.visitors[id] == nil {
			delete(s.byIP, key)
		}
	}
}
