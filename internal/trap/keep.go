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

// ExpireCopy deletes the events in a copy of the log that are older than keep. A visitor
// with a claim or a scenario keeps all of its events until the last one is that old,
// because its games are rebuilt from them. Unlike the trap with its own log, it expects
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
	defer log.Close()
	type event struct {
		T                        time.Time
		Visitor, Claim, Scenario string
	}
	// each gives every line, with nil for one that is no event, and whether it is the last.
	each := func(do func(line []byte, e *event, last bool) error) error {
		r, skip := bufio.NewReaderSize(io.NewSectionReader(log, 0, info.Size()), maxLogLine), false
		for pos := int64(0); ; {
			line, err := r.ReadSlice('\n')
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
				return err
			}
			pos += int64(len(line))
			e := &event{}
			if err != nil || skip || json.Unmarshal(line, e) != nil || len(e.Visitor) > maxID || e.T.After(now.Add(clockSlip)) {
				e = nil
			}
			skip = err != nil
			if err := do(line, e, pos == info.Size() && !skip); err != nil {
				return err
			}
		}
	}
	whole := map[string]time.Time{} // last event of the visitors that are kept whole
	if err := each(func(_ []byte, e *event, _ bool) error {
		if e == nil {
			return nil
		}
		if last, known := whole[e.Visitor]; known && e.T.After(last) || !known && (e.Claim != "" || e.Scenario != "") && len(whole) < maxKept {
			whole[e.Visitor] = e.T // the dates need not be in order
		}
		return nil
	}); err != nil {
		return err
	}
	tmp, err := os.OpenFile(file+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY|openFlags, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // gone already if all went well
	defer tmp.Close()
	w, dropped := bufio.NewWriter(tmp), false
	if err := each(func(line []byte, e *event, last bool) error {
		if last || e != nil && (now.Sub(e.T) <= keep || now.Sub(whole[e.Visitor]) <= keep) {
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
