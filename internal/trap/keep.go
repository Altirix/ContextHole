package trap

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const maxKept = 100_000 // visitors that are kept whole

// copiedEvent is what decides whether a line stays in a copy of the log.
type copiedEvent struct {
	T                        time.Time
	Visitor, Claim, Scenario string
	Edition                  int
}

// eachCopied gives every line, with nil for one that is no event, and whether it is the last.
func eachCopied(log io.ReaderAt, size int64, now time.Time, do func(line []byte, e *copiedEvent, last bool) error) error {
	r, skip := bufio.NewReaderSize(io.NewSectionReader(log, 0, size), maxLogLine), false
	for pos := int64(0); ; {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return err
		}
		pos += int64(len(line))
		e := &copiedEvent{}
		if err != nil || skip || json.Unmarshal(line, e) != nil || len(e.Visitor) > maxID || e.T.After(now.Add(clockSlip)) {
			e = nil
		}
		skip = err != nil
		if err := do(line, e, pos == size && !skip); err != nil {
			return err
		}
	}
}

// latest keeps the date of a visitor's last event, for those that begin counts.
func latest(dates map[string]time.Time, e *copiedEvent, begin bool) {
	if last, known := dates[e.Visitor]; known && e.T.After(last) || !known && begin && len(dates) < maxKept {
		dates[e.Visitor] = e.T // the dates need not be in order
	}
}

// ExpireCopy deletes the events in a copy of the log that are older than keep. A visitor
// with a claim or a scenario keeps all of its events until the last one is that old,
// because its games are rebuilt from them, and any other one the event with its edition. Unlike the trap with its own log, it expects
// lines that are no events, and deletes them. The other lines do not change by a byte, and
// the last one always stays, because the copy goes on from there.
func ExpireCopy(dir string, keep time.Duration, now time.Time) error {
	file := filepath.Join(dir, "events.jsonl")
	log, info, err := openShared(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer shut(log)
	whole := map[string]time.Time{} // last event of the visitors that are kept whole
	first := map[string]time.Time{} // and of those with an edition
	if err := eachCopied(log, info.Size(), now, func(_ []byte, e *copiedEvent, _ bool) error {
		if e == nil {
			return nil
		}
		latest(whole, e, e.Claim != "" || e.Scenario != "")
		latest(first, e, e.Edition != 0)
		return nil
	}); err != nil {
		return err
	}
	tmp, err := os.OpenFile(filepath.Clean(file+".tmp"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY|openFlags, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // gone already if all went well
	defer shut(tmp)
	w, dropped := bufio.NewWriter(tmp), false
	if err := eachCopied(log, info.Size(), now, func(line []byte, e *copiedEvent, last bool) error {
		if last || e != nil && (now.Sub(e.T) <= keep || now.Sub(whole[e.Visitor]) <= keep || e.Edition != 0 && now.Sub(first[e.Visitor]) <= keep) {
			_, err := w.Write(line)
			return err
		}
		dropped = true
		return nil
	}); err != nil || !dropped {
		return err
	}
	if err := errors.Join(w.Flush(), tmp.Chmod(sharedMode(dir)), tmp.Sync()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}
