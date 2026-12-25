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
// would be gone when it comes back.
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
	end, old, stay := s.size, s.log, map[string]bool{}
	s.since = time.Time{}
	for id, v := range s.visitors {
		if (len(v.Claims) > 0 || v.Scenario != "") && !v.Last.Before(before) {
			stay[id] = true
		}
	}
	s.mu.Unlock()

	file := filepath.Join(s.dir, "events.jsonl")
	tmp, err := os.OpenFile(file+".tmp", os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o600)
	if err != nil {
		return 0, err
	}
	defer func() {
		if err != nil || deleted == 0 {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	w, size, spent, gone := bufio.NewWriterSize(tmp, 1<<20), int64(0), map[string]int64{}, map[string]bool{}
	r, d := bufio.NewReaderSize(io.NewSectionReader(old, 0, end), 1<<20), decoder{}
	oldest, began, unpaid := time.Time{}, time.Now(), 0
	var e Event
	for {
		line, err := nextLine(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, err
		}
		if unpaid += len(line); unpaid > 1<<20 { // there is no hurry, and visitors need the only core
			time.Sleep(time.Since(began))
			began, unpaid = time.Now(), 0
		}
		e = Event{}
		if err := d.event(line, &e); err != nil {
			return 0, err
		}
		if e.T.Before(before) && !stay[e.Visitor] {
			gone[e.Visitor] = true
			deleted++
			continue
		}
		if _, err := w.Write(line); err != nil {
			return 0, err
		}
		if oldest.IsZero() || e.T.Before(oldest) {
			oldest = e.T
		}
		size += int64(len(line))
		spent[budgetKey(e.IP)] += int64(len(line))
	}
	if deleted == 0 {
		return 0, nil
	}
	if err := w.Flush(); err != nil {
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
		if gone[id] && !stay[id] && (len(v.Claims) > 0 || v.Scenario != "") && !v.Last.Before(before) {
			return 0, fmt.Errorf("%s came back meanwhile, so the next day has to do it", v.Name)
		}
	}
	more, err := io.Copy(tmp, io.NewSectionReader(old, end, s.size-end))
	if err != nil {
		return 0, err
	}
	if err := os.Rename(tmp.Name(), file); err != nil {
		return 0, err
	}
	old.Close()
	s.log, s.size, s.spent, s.warned = tmp, size+more, spent, s.warned && size+more > s.maxSize/5*4
	if s.oldest = s.since; !oldest.IsZero() {
		s.dated(oldest)
	}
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
	return deleted, nil
}
