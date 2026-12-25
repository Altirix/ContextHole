package trap

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// The dashboard can run on another machine. That machine connects to the trap's server
// over SSH, with a key that can only start Send, and keeps a copy of what the trap wrote.
// The dashboard then reads the copy. The trap's server never connects anywhere, and
// nothing that it sends is trusted: whoever took it over writes the answers.

const (
	maxSend     = 4 << 20 // of the log in one answer
	maxAsk      = 16 << 10
	maxAnchors  = 64 // last lines of the copy that say where to go on
	anchorBytes = 1 << 20
	pullTimeout = time.Minute // for one answer
	pullSlowest = time.Minute // between two attempts that fail
	expireEvery = 24 * time.Hour
)

// ask is what the copy has. The trap's log can lose its oldest lines, so a place in it
// means nothing on its own, and the last lines are what counts.
type ask struct {
	From  int64    `json:"from"`  // where they ended last time, a guess that saves a search
	Lines []string `json:"lines"` // hashes of the last lines, newest first
}

// delivery comes before the bytes that it counts: of the log, the pulse and the placements.
type delivery struct {
	Next    int64 `json:"next"`    // where this part of the log ends
	Size    int64 `json:"size"`    // of the whole log
	Missing int   `json:"missing"` // newest lines of the copy that the log does not have
	Log     int   `json:"log"`
	Pulse   int   `json:"pulse"`
	Places  int   `json:"places"`
}

func hashLine(line []byte) string {
	h := sha256.Sum256(line)
	return hex.EncodeToString(h[:])
}

// Send answers one request for what is new. It runs on the trap's server for the key of
// the dashboard's machine, and only reads.
func Send(dir string, in io.Reader, out io.Writer) error {
	line, err := bufio.NewReader(io.LimitReader(in, maxAsk)).ReadBytes('\n')
	if err != nil {
		return errors.New("no request")
	}
	var q ask
	if err := json.Unmarshal(line, &q); err != nil {
		return errors.New("the request makes no sense")
	}
	var a delivery
	var part []byte
	log, info, err := openShared(filepath.Join(dir, "events.jsonl"))
	switch {
	case errors.Is(err, fs.ErrNotExist): // the trap has not started yet
		a.Missing = len(q.Lines)
	case err != nil:
		return err
	default:
		defer shut(log)
		a.Size = info.Size()
		if a.Next, a.Missing, err = resume(log, a.Size, q); err != nil {
			return err
		}
		if part, err = io.ReadAll(io.NewSectionReader(log, a.Next, min(a.Size-a.Next, maxSend))); err != nil {
			return err
		}
		whole := bytes.LastIndexByte(part, '\n') + 1 // the rest of the last line is still to come
		if whole == 0 && len(part) > maxLogLine {
			return errors.New("the log has a line that is too long")
		}
		part = part[:whole]
		a.Next += int64(whole)
	}
	var files [2][]byte
	for i, file := range []string{pulseFile(dir), placementsFile(dir)} {
		if files[i], err = readShared(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	a.Log, a.Pulse, a.Places = len(part), len(files[0]), len(files[1])
	head, err := json.Marshal(a)
	if err != nil {
		return err
	}
	for _, b := range [][]byte{append(head, '\n'), part, files[0], files[1]} {
		if _, err := out.Write(b); err != nil {
			return err
		}
	}
	return nil
}

// resume finds the end of the newest line that the copy has too.
func resume(log io.ReaderAt, size int64, q ask) (at int64, missing int, err error) {
	if len(q.Lines) == 0 {
		return 0, 0, nil
	}
	if q.From > 0 && q.From <= size {
		last, err := lastLines(log, q.From, 1)
		if err != nil {
			return 0, 0, err
		}
		if len(last) == 1 && last[0] == q.Lines[0] {
			return q.From, 0, nil
		}
	}
	places := map[string]int{}
	for i, h := range slices.Backward(q.Lines) {
		places[h] = i
	}
	missing = len(q.Lines)
	r := bufio.NewReaderSize(io.NewSectionReader(log, 0, size), maxLogLine)
	skip := false // in the middle of a line that is too long
	for pos := int64(0); ; {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, io.EOF) {
			return at, missing, nil
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return 0, 0, err
		}
		pos += int64(len(line))
		if err == nil && !skip {
			if i, ok := places[hashLine(line)]; ok && i <= missing {
				at, missing = pos, i
			}
		}
		skip = err != nil
	}
}

// lastLines hashes up to n lines that end at size, newest first. Nothing may follow the last one.
func lastLines(f io.ReaderAt, size int64, n int) ([]string, error) {
	most := int64(anchorBytes)
	if n == 1 {
		most = maxLogLine // the usual request, every few seconds
	}
	start := max(0, size-most)
	b := make([]byte, size-start)
	if _, err := f.ReadAt(b, start); err != nil && err != io.EOF {
		return nil, err
	}
	if len(b) == 0 || b[len(b)-1] != '\n' {
		return nil, nil
	}
	var out []string
	for len(b) > 0 && len(out) < n {
		i := bytes.LastIndexByte(b[:len(b)-1], '\n')
		if i < 0 && start > 0 {
			break // the line begins further back
		}
		out = append(out, hashLine(b[i+1:]))
		b = b[:i+1]
	}
	return out, nil
}

// Link is what the copying process says about itself. The dashboard needs it to tell a
// trap that stopped from a connection that broke.
type Link struct {
	T        time.Time `json:"t"`        // last time that it worked
	Trouble  string    `json:"trouble"`  // a key of troubles, or empty
	Size     int64     `json:"size"`     // of the log on the trap's server
	Replaced time.Time `json:"replaced"` // last time that lines were gone there which the copy has
}

// troubles are the only words about a broken link that reach the dashboard. What the
// other side says about it stays in the journal.
var troubles = map[string]string{
	"connect": "its server does not answer",
	"hostkey": "its server has another host key than the one you set",
	"key":     "its server refuses the key",
	"answer":  "its server sends nothing that makes sense",
	"disk":    "the copy of the log cannot be written",
	"full":    "the copy of the log has reached its size limit",
}

func linkFile(dir string) string { return filepath.Join(dir, "link.json") }

// readLink returns nil if the trap runs on this machine.
func readLink(dir string, now time.Time) *Link {
	b, err := readShared(linkFile(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	l := &Link{}
	if err != nil || json.Unmarshal(b, l) != nil || l.T.After(now.Add(pulseLate)) {
		return &Link{Trouble: "disk"}
	}
	return l
}

// broken reports whether a late pulse is the fault of the link: it was not late yet when
// the link last worked.
func (l *Link) broken(pulse, now time.Time) bool {
	return l != nil && now.Sub(pulse) > pulseLate && l.T.Sub(pulse) <= pulseLate
}

func (l *Link) why() string {
	if w := troubles[l.Trouble]; w != "" {
		return w
	}
	return "the process that copies its log has stopped"
}

// trouble is an error with a key of troubles.
type trouble struct {
	kind string
	err  error
}

func (t trouble) Error() string { return troubles[t.kind] + ": " + t.err.Error() }
func (t trouble) Unwrap() error { return t.err }

// Puller keeps a copy of what the trap writes on another machine. It only ever adds to
// the copy, so whoever takes over that machine cannot delete what is here already.
type Puller struct {
	Dir     string // of the copy
	Address string // host:port of the real SSH server next to the trap
	Config  *ssh.ClientConfig
	Every   time.Duration
	Keep    time.Duration // events older than this are deleted, 0 keeps them
	MaxSize int64         // of the copy

	link    Link
	from    int64
	places  []byte
	lost    bool // the last answer missed lines that the copy has
	expired time.Time
	conn    net.Conn
	client  *ssh.Client
}

// PullConfig is the SSH side of a Puller: one key of ours, and one host key that is accepted.
func PullConfig(user string, key []byte, hostKey string) (*ssh.ClientConfig, error) {
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("the key: %w", err)
	}
	host, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hostKey))
	if err != nil {
		return nil, fmt.Errorf("the host key: %w", err)
	}
	algorithms := []string{host.Type()}
	if host.Type() == ssh.KeyAlgoRSA {
		algorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyAlgorithms: algorithms,
		HostKeyCallback: func(_ string, _ net.Addr, got ssh.PublicKey) error {
			if !bytes.Equal(got.Marshal(), host.Marshal()) {
				return trouble{"hostkey", errors.New("it is " + ssh.FingerprintSHA256(got))}
			}
			return nil
		},
	}, nil
}

// Run copies until the process ends.
func (p *Puller) Run() {
	wait := p.Every
	for {
		more, err := p.Pull(time.Now())
		switch {
		case err != nil:
			slog.Error("could not copy from the trap", "err", err)
			wait = min(max(2*wait, time.Second), max(pullSlowest, p.Every))
		case more:
			continue
		default:
			wait = p.Every
		}
		time.Sleep(wait)
	}
}

// Pull copies what is new, up to a limit, and reports whether there is more.
func (p *Puller) Pull(now time.Time) (more bool, err error) {
	if p.expired.IsZero() { // the first time
		if l := readLink(p.Dir, now); l != nil {
			p.link = *l
		}
		if err := repair(p.log()); err != nil {
			return false, p.report(trouble{"disk", err})
		}
	}
	if p.Keep > 0 && now.Sub(p.expired) >= expireEvery {
		if err := ExpireCopy(p.Dir, p.Keep, now); err != nil {
			slog.Error("could not delete old events", "err", err)
		}
	}
	if now.Sub(p.expired) >= expireEvery {
		p.expired = now
	}
	more, err = p.pull(now)
	if err != nil && p.client != nil {
		shut(p.client)
		p.client = nil
	}
	return more, p.report(err)
}

// report tells the dashboard how the last attempt went.
func (p *Puller) report(err error) error {
	var t trouble
	p.link.Trouble = ""
	if errors.As(err, &t) {
		p.link.Trouble = t.kind
	} else if err != nil {
		p.link.Trouble = "answer"
	}
	b, bad := json.Marshal(p.link)
	if bad == nil {
		bad = writeShared(p.Dir, linkFile(p.Dir), b)
	}
	return errors.Join(err, bad)
}

func (p *Puller) log() string { return filepath.Join(p.Dir, "events.jsonl") }

func (p *Puller) pull(now time.Time) (more bool, err error) {
	q := ask{From: p.from}
	size := int64(0)
	log, info, err := openShared(p.log())
	if err == nil {
		size = info.Size()
		q.Lines, err = lastLines(log, size, maxAnchors)
		shut(log)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, trouble{"disk", err}
	}
	a, part, pulse, places, err := p.fetch(q)
	if err != nil {
		return false, err
	}
	if size+int64(len(part)) > p.MaxSize {
		return false, trouble{"full", fmt.Errorf("it may have %d bytes", p.MaxSize)}
	}
	if len(part) > 0 {
		if err := addTo(p.log(), size, part, sharedMode(p.Dir)); err != nil {
			return false, trouble{"disk", err}
		}
	}
	p.from = a.Next
	if a.Missing > 0 && !p.lost { // and it stays so until something new is logged there
		slog.Warn("the log on the trap's server lost lines that the copy still has", "at least", a.Missing)
		p.link.Replaced = now.UTC()
	}
	p.lost = a.Missing > 0 && len(part) == 0
	if len(pulse) > 0 {
		if err := writeShared(p.Dir, pulseFile(p.Dir), pulse); err != nil {
			return false, trouble{"disk", err}
		}
	}
	if len(places) > 0 && !bytes.Equal(places, p.places) {
		if err := writeShared(p.Dir, placementsFile(p.Dir), places); err != nil {
			return false, trouble{"disk", err}
		}
		p.places = places
	}
	p.link.T, p.link.Size = now.UTC(), a.Size
	return a.Next < a.Size && len(part) > 0, nil
}

// fetch sends one request over the connection, and opens that first if there is none.
func (p *Puller) fetch(q ask) (a delivery, log, pulse, places []byte, err error) {
	fail := func(kind string, err error) (delivery, []byte, []byte, []byte, error) {
		return delivery{}, nil, nil, nil, trouble{kind, err}
	}
	if p.client == nil {
		conn, err := net.DialTimeout("tcp", p.Address, 15*time.Second)
		if err != nil {
			return fail("connect", err)
		}
		_ = conn.SetDeadline(time.Now().Add(pullTimeout))
		c, channels, requests, err := ssh.NewClientConn(conn, p.Address, p.Config)
		if err != nil {
			shut(conn)
			var known trouble
			var auth *ssh.ServerAuthError
			switch {
			case errors.As(err, &known):
				return fail(known.kind, known.err)
			case errors.As(err, &auth) || strings.Contains(err.Error(), "unable to authenticate"):
				return fail("key", err)
			}
			return fail("connect", err)
		}
		p.conn, p.client = conn, ssh.NewClient(c, channels, requests)
	}
	_ = p.conn.SetDeadline(time.Now().Add(pullTimeout))
	s, err := p.client.NewSession()
	if err != nil {
		return fail("connect", err)
	}
	defer shut(s)
	line, err := json.Marshal(q)
	if err != nil {
		return fail("answer", err)
	}
	s.Stdin = bytes.NewReader(append(line, '\n'))
	out, err := s.StdoutPipe()
	if err != nil {
		return fail("connect", err)
	}
	if err := s.Start("chhp send"); err != nil { // the server runs its own command whatever is said here
		return fail("answer", err)
	}
	if a, log, pulse, places, err = readAnswer(out); err != nil {
		return fail("answer", err)
	}
	return a, log, pulse, places, nil
}

// readAnswer takes no more than Send would send, and only whole lines of the log.
func readAnswer(in io.Reader) (a delivery, log, pulse, places []byte, err error) {
	r := bufio.NewReaderSize(in, 4096)
	head, err := r.ReadSlice('\n')
	if err != nil {
		return a, nil, nil, nil, fmt.Errorf("no answer: %w", err)
	}
	if err := json.Unmarshal(head, &a); err != nil {
		return a, nil, nil, nil, errors.New("an answer of another kind")
	}
	if a.Next < 0 || a.Size < a.Next || a.Missing < 0 || a.Log < 0 || a.Log > maxSend ||
		a.Pulse < 0 || a.Pulse > maxShared || a.Places < 0 || a.Places > maxShared {
		return a, nil, nil, nil, errors.New("an answer with sizes that cannot be")
	}
	for _, x := range []struct {
		to *[]byte
		n  int
	}{{&log, a.Log}, {&pulse, a.Pulse}, {&places, a.Places}} {
		*x.to = make([]byte, x.n)
		if _, err := io.ReadFull(r, *x.to); err != nil {
			return a, nil, nil, nil, fmt.Errorf("half an answer: %w", err)
		}
	}
	for rest := log; len(rest) > 0; {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 || i >= maxLogLine {
			return a, nil, nil, nil, errors.New("a line of the log that is too long or has no end")
		}
		rest = rest[i+1:]
	}
	return a, log, pulse, places, nil
}

// addTo appends to a file of a known size, or leaves it as it was.
func addTo(file string, size int64, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(filepath.Clean(file), os.O_CREATE|os.O_WRONLY|openFlags, 0o600)
	if err != nil {
		return err
	}
	defer shut(f)
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if _, err = f.WriteAt(b, size); err == nil {
		err = f.Sync()
	}
	if err != nil {
		return errors.Join(err, f.Truncate(size))
	}
	return nil
}

// repair cuts off a last line without an end, which a crash can leave.
func repair(file string) error {
	f, err := os.OpenFile(filepath.Clean(file), os.O_RDWR|openFlags, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer shut(f)
	info, err := f.Stat()
	if err != nil {
		return err
	}
	for end := info.Size(); end > 0; {
		start := max(0, end-maxLogLine)
		b, err := io.ReadAll(io.NewSectionReader(f, start, end-start))
		if err != nil {
			return err
		}
		if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
			end = start + int64(i) + 1
			if end == info.Size() {
				return nil
			}
			return f.Truncate(end)
		}
		end = start
	}
	return f.Truncate(0)
}
