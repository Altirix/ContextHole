package trap

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// far is the trap's server as the copying process sees it: an SSH server that runs one
// command, whatever it is asked for.
type far struct {
	address string
	hostKey string
	key     []byte
	conns   atomic.Int32
	reply   func(in io.Reader, out io.Writer) error
}

func newKey(t testing.TB) ([]byte, ssh.Signer) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block), signer
}

func newFar(t testing.TB, dir string) *far {
	f := &far{reply: func(in io.Reader, out io.Writer) error { return Send(dir, in, out) }}
	_, host := newKey(t)
	var own ssh.Signer
	f.key, own = newKey(t)
	f.hostKey = string(ssh.MarshalAuthorizedKey(host.PublicKey()))
	config := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(k.Marshal(), own.PublicKey().Marshal()) {
			return nil, fmt.Errorf("another key")
		}
		return nil, nil
	}}
	config.AddHostKey(host)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shut(l) })
	f.address = l.Addr().String()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			f.conns.Add(1)
			go f.serve(conn, config)
		}
	}()
	return f
}

// serve answers one connection.
func (f *far) serve(conn net.Conn, config *ssh.ServerConfig) {
	defer shut(conn)
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for n := range channels {
		ch, requests, err := n.Accept()
		if err != nil {
			return
		}
		go f.run(ch, requests)
	}
}

// run gives the reply to every command on a channel.
func (f *far) run(ch ssh.Channel, requests <-chan *ssh.Request) {
	for r := range requests {
		_ = r.Reply(r.Type == "exec", nil)
		if r.Type == "exec" {
			_ = f.reply(ch, ch)
			shut(ch)
		}
	}
}

func newPuller(t testing.TB, f *far, dir string) *Puller {
	config, err := PullConfig("chhp-send", f.key, f.hostKey)
	if err != nil {
		t.Fatal(err)
	}
	p := &Puller{Dir: dir, Address: f.address, Config: config, Every: time.Second, MaxSize: 1 << 30}
	t.Cleanup(func() {
		if p.client != nil {
			must(t, p.client.Close())
		}
	})
	return p
}

func pullAll(t testing.TB, p *Puller, now time.Time) {
	t.Helper()
	for more := true; more; {
		var err error
		if more, err = p.Pull(now); err != nil {
			t.Fatal(err)
		}
	}
}

func read(t testing.TB, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.Clean(dir), "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func putLog(t testing.TB, dir, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// events makes lines from one number up to another, one minute apart and dated before now.
func events(now time.Time, from, to int) string {
	var b strings.Builder
	for i := from; i < to; i++ {
		line, _ := json.Marshal(Event{T: now.Add(time.Duration(i-10000) * time.Minute), Type: "probe", Visitor: "v", IP: "192.0.2.1", Path: fmt.Sprint("/", i)})
		b.Write(append(line, '\n'))
	}
	return b.String()
}

// The dashboard shows the same from the copy as from the trap's own files.
func TestDashboardOnAnotherMachine(t *testing.T) {
	r := newRig(t, 1<<24)
	if _, err := Plant(r.dir, "http://trap", "web-01", "db"); err != nil {
		t.Fatal(err)
	}
	const ip = "192.0.2.1"
	id := r.enter(`{"resource":"db-primary","handle":"x"}`, ip)
	must(t, r.store.Beat(time.Now()))
	f, dir := newFar(t, r.dir), filepath.Join(t.TempDir(), "copy")
	must(t, os.Mkdir(dir, 0o750)) // as systemd makes it
	pull := newPuller(t, f, dir)
	pullAll(t, pull, time.Now())
	near, there := newPanel(t, r.dir, filepath.Join(t.TempDir(), "a")), newPanel(t, dir, filepath.Join(t.TempDir(), "b"))
	same := func() {
		t.Helper()
		near.catchUp()
		there.catchUp()
		if read(t, dir) != read(t, r.dir) {
			t.Fatal("the copy differs")
		}
		var a, b map[string]any
		_, x := near.get("/api/state")
		_, y := there.get("/api/state")
		must(t, json.Unmarshal([]byte(x), &a))
		must(t, json.Unmarshal([]byte(y), &b))
		delete(a, "now")
		delete(b, "now")
		x, y = fmt.Sprint(a), fmt.Sprint(b)
		if x != y || !strings.Contains(x, "web-01") || a["trap_down"] != false || b["link_down"] != "" {
			t.Errorf("\nnear  %s\nthere %s", x, y)
		}
	}
	same()
	_, out, _ := r.do("GET", "/recovery/claims/"+id+"/session-log", "", ip)
	r.do("POST", "/recovery/claims/"+id+"/session-log", `{"input":["`+solve("session-log", out)+`"]}`, ip)
	pullAll(t, pull, time.Now())
	same()
	if code, body := there.get("/api/replay/" + id + "/session-log"); code != 200 || !strings.Contains(body, `"total": 2`) {
		t.Error(code, body)
	}
	if n := f.conns.Load(); n != 1 {
		t.Errorf("%d connections, one is enough", n)
	}
	for _, name := range []string{"events.jsonl", "pulse.json", "placements.json", "link.json"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || info.Mode().Perm() != 0o640 {
			t.Error(name, info, err)
		}
	}
}

func TestCopyKeepsWhatTheServerLoses(t *testing.T) {
	now := time.Now().UTC()
	src, dir := t.TempDir(), t.TempDir()
	f := newFar(t, src)
	p := newPuller(t, f, dir)
	want := events(now, 0, 200)
	replaced := time.Time{}
	step := func(what, there string, added string, lost bool) {
		t.Helper()
		putLog(t, src, there)
		now = now.Add(time.Second)
		pullAll(t, p, now)
		if want += added; read(t, dir) != want {
			t.Fatalf("%s: the copy is not what it should be", what)
		}
		if p.link.Replaced.After(replaced) != lost {
			t.Errorf("%s: replaced at %s", what, p.link.Replaced)
		}
		replaced = p.link.Replaced
	}
	base := now
	step("first", events(base, 0, 200), "", false)
	step("half a line", events(base, 0, 201)+`{"t":"20`, events(base, 200, 201), false)
	step("old ones deleted", events(base, 150, 210), events(base, 201, 210), false)
	p = newPuller(t, f, dir) // a restart forgets the place
	step("restart", events(base, 150, 212), events(base, 210, 212), false)
	step("last ones lost in a crash", events(base, 150, 205), "", true)
	step("still lost", events(base, 150, 205), "", false)
	step("and going on", events(base, 150, 205)+events(base, 300, 302), events(base, 300, 302), false)
	step("emptied", "", "", true)
	step("another log", events(base, 400, 420), events(base, 400, 420), false)
	must(t, os.Remove(filepath.Join(src, "events.jsonl")))
	pullAll(t, p, now)
	if read(t, dir) != want {
		t.Error("the copy went with the log")
	}
}

func TestCopyIsRepairedAndCaughtUpInParts(t *testing.T) {
	now := time.Now()
	src, dir := t.TempDir(), t.TempDir()
	all := events(now, -90000, 0)
	if len(all) < maxSend*3/2 {
		t.Fatal("too short for two parts")
	}
	putLog(t, src, all)
	putLog(t, dir, events(now, -90000, -89990)+`{"t":"2026`)
	p := newPuller(t, newFar(t, src), dir)
	if more, err := p.Pull(now); err != nil || !more {
		t.Fatal(more, err)
	}
	pullAll(t, p, now)
	if read(t, dir) != all {
		t.Error("the copy differs")
	}
	p.MaxSize = int64(len(all))
	putLog(t, src, all+events(now, 0, 1))
	if _, err := p.Pull(now); err == nil || p.link.Trouble != "full" || read(t, dir) != all {
		t.Error("the limit does not hold:", err)
	}
}

func TestOldEventsAreDeletedFromTheCopy(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	young := events(now, 9000, 9100)
	putLog(t, dir, events(now, 0, 50)+"no event\n"+strings.Repeat("x", 3*maxLogLine)+"\n"+young)
	if err := ExpireCopy(dir, 24*time.Hour, now); err != nil || read(t, dir) != young {
		t.Error("not only the young ones are left", err)
	}
	last := events(now, 8, 9)
	putLog(t, dir, events(now, 0, 8)+last)
	if err := ExpireCopy(dir, time.Hour, now); err != nil || read(t, dir) != last {
		t.Error("the last line has to stay", err)
	}
	if err := ExpireCopy(t.TempDir(), time.Hour, now); err != nil {
		t.Error(err)
	}
	// A player stays whole while it is still there.
	player := strings.ReplaceAll(events(now, 0, 1)+events(now, 9999, 10000), `"visitor":"v"`, `"visitor":"p","claim":"c"`)
	putLog(t, dir, events(now, 0, 9)+player+last)
	if err := ExpireCopy(dir, time.Hour, now); err != nil || read(t, dir) != player+last {
		t.Error("the player is not whole", err)
	}
	// Whoever writes the log cannot make it go with an event from long ago.
	forged := strings.ReplaceAll(events(now, 0, 1), `"visitor":"v"`, `"visitor":"p"`)
	putLog(t, dir, player+forged+last)
	if err := ExpireCopy(dir, time.Hour, now); err != nil || read(t, dir) != player+forged+last {
		t.Error("an old date made the player go", err)
	}
	// Nor fill the memory with names.
	long := strings.ReplaceAll(events(now, 9998, 9999), `"visitor":"v"`, `"claim":"c","visitor":"`+strings.Repeat("v", maxID+1)+`"`)
	putLog(t, dir, long+last)
	if err := ExpireCopy(dir, time.Hour, now); err != nil || read(t, dir) != last {
		t.Error("a name that is too long is kept", err)
	}
	putLog(t, dir, last)
	// The copy goes on after its last line, and does not fetch the old ones again.
	src := t.TempDir()
	putLog(t, src, events(now, 0, 9)+young)
	p := newPuller(t, newFar(t, src), dir)
	p.Keep = 24 * time.Hour
	pullAll(t, p, now)
	if read(t, dir) != last+young {
		t.Error("the copy differs")
	}
}

func TestBrokenLinkIsNotAStoppedTrap(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	f := newFar(t, src)
	now := time.Now()
	good := newPuller(t, f, dir)
	w := newPanel(t, dir, filepath.Join(t.TempDir(), "mark"))
	at := func(d time.Duration, p *Puller, beat bool, want string) {
		t.Helper()
		if beat {
			b, _ := json.Marshal(Pulse{T: now.Add(d)})
			must(t, os.WriteFile(pulseFile(src), b, 0o600))
		}
		_, err := p.Pull(now.Add(d))
		if (err == nil) != (p == good) {
			t.Fatal(err)
		}
		w.alerts = nil
		if err := w.CatchUp(now.Add(d)); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(w.alerts, "|"); got != want {
			t.Errorf("after %s: %q, want %q", d, got, want)
		}
	}
	other := newPuller(t, newFar(t, src), dir)
	wrongHost := newPuller(t, f, dir)
	wrongHost.Config = other.Config
	wrongKey := newPuller(t, f, dir)
	spare, _ := newKey(t)
	wrongKey.Config = newPuller(t, &far{key: spare, hostKey: f.hostKey}, dir).Config
	nobody := newPuller(t, f, dir)
	nobody.Address = "127.0.0.1:1"

	at(0, good, true, "")
	at(30*time.Second, wrongHost, false, "")
	at(2*time.Minute, wrongHost, false, "trap: Nothing arrives from the trap, because "+troubles["hostkey"]+". It may still be running")
	at(3*time.Minute, good, true, "trap: The trap can be reached again")
	at(5*time.Minute, wrongKey, false, "trap: Nothing arrives from the trap, because "+troubles["key"]+". It may still be running")
	at(6*time.Minute, good, false, "trap: The trap has stopped. Nothing is caught until it runs again")
	at(7*time.Minute, good, true, "trap: The trap is running again")
	at(7*time.Minute+10*time.Second, good, false, "") // the pulse is always a bit older than the link
	at(8*time.Minute+5*time.Second, nobody, false, "trap: Nothing arrives from the trap, because "+troubles["connect"]+". It may still be running")
}

// Whoever takes over the trap's server writes the answers.
func TestHostileAnswers(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	f := newFar(t, src)
	putLog(t, dir, events(time.Now(), 0, 3))
	before := read(t, dir)
	line := events(time.Now(), 3, 4)
	for name, reply := range map[string]string{
		"nothing":       "",
		"no header":     strings.Repeat("x", 1<<16),
		"another kind":  "[1]\n",
		"negative":      `{"log":-1}` + "\n",
		"too much":      `{"next":9999999999,"size":9999999999,"log":9999999999}` + "\n",
		"half a line":   fmt.Sprintf(`{"next":9,"size":9,"log":%d}`+"\n%s", len(line)-1, line),
		"cut short":     `{"next":9,"size":9,"log":500}` + "\n" + line,
		"a long line":   fmt.Sprintf(`{"next":9,"size":9,"log":%d}`+"\n%s\n", maxLogLine+1, strings.Repeat("x", maxLogLine)),
		"a large pulse": fmt.Sprintf(`{"pulse":%d}`+"\n", maxShared+1),
	} {
		f.reply = func(_ io.Reader, out io.Writer) error { _, err := io.WriteString(out, reply); return err }
		p := newPuller(t, f, dir)
		if _, err := p.Pull(time.Now()); err == nil || p.link.Trouble != "answer" {
			t.Errorf("%s: %v", name, err)
		}
		if read(t, dir) != before {
			t.Fatalf("%s changed the copy", name)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 2 {
		t.Error("more than the log and the state of the link:", left)
	}
}

func TestSendOnlyReadsPlainFiles(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret")
	must(t, os.WriteFile(outside, []byte("{\"secret\":1}\n"), 0o600))
	for _, name := range []string{"events.jsonl", "pulse.json", "placements.json"} {
		dir := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := Send(dir, strings.NewReader("{}\n"), &out); err == nil || out.Len() > 0 {
			t.Error(name, "is followed as a link:", out.String())
		}
	}
	for _, in := range []string{"", "{}", "x\n", strings.Repeat("x", maxAsk) + "\n"} {
		var out bytes.Buffer
		if err := Send(t.TempDir(), strings.NewReader(in), &out); err == nil || out.Len() > 0 {
			t.Errorf("%.20q got %q", in, out.String())
		}
	}
}

// Whatever comes back, only whole lines of a sane length are taken.
func FuzzAnswer(f *testing.F) {
	f.Add([]byte("{\"next\":4,\"size\":4,\"log\":4,\"pulse\":2}\n{}\n\n{}"))
	f.Add([]byte("{\"next\":-1}\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		a, log, pulse, places, err := readAnswer(bytes.NewReader(b))
		if err != nil {
			return
		}
		if len(log)+len(pulse)+len(places) > len(b) || len(log) > 0 && !bytes.HasSuffix(log, []byte("\n")) || a.Next > a.Size {
			t.Errorf("%+v %q", a, log)
		}
		if slices.ContainsFunc(bytes.Split(log, []byte("\n")), func(l []byte) bool { return len(l) >= maxLogLine }) {
			t.Error("a long line")
		}
	})
}
