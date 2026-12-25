package trap

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestShellLeadsToTheGame(t *testing.T) {
	r := newRig(t, 1<<22)
	sh := r.srv.newShell("192.0.2.1", "deploy")
	run := func(line, want string) string {
		t.Helper()
		out, _ := sh.run(line)
		if !strings.Contains(out, want) {
			t.Fatalf("%s\n%s", line, out)
		}
		return out
	}
	// Nothing on the first screens says "go and play". Each clue leads to the next.
	for _, line := range []string{"cat ~/.bash_history", "cat /opt/app/.env", "escrow list", "escrow show db-primary"} {
		if out := strings.ToLower(run(line, "")); strings.Contains(out, "game") || strings.Contains(out, "arcade") {
			t.Errorf("%s gives the game away:\n%s", line, out)
		}
	}
	run("cat ~/.bash_history | grep escrow", "escrow show db-primary")
	run("cat /opt/app/.env", "escrow show db-primary")
	run("sudo escrow show db-primary", "/recovery/handbook")
	run("escrow handbook", "/recovery/claims")
	run(`curl -s -X POST http://escrow.internal/recovery/claims -H 'Content-Type: application/json' -d '{"resource":"db-primary","handle":"zed"}' > /tmp/c.json; grep claim /tmp/c.json`, `"claim"`)
	var claim string
	for claim = range r.store.claims {
	}
	run(`curl -sX POST http://escrow.internal/recovery/claims/`+claim+`/session-log -d '{"input":["0123abcd"]}'`, `"output"`)
	if v := r.store.visitors[r.store.claims[claim].Visitor]; v.Moves != 1 || v.Operator != "zed" || v.Prize != "db" {
		t.Errorf("%+v", v)
	}
}

func TestShellStaysInsideTheTrap(t *testing.T) {
	r := newRig(t, 1<<22)
	hits := 0
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer shut(l)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			hits++
			shut(c)
		}
	}()
	secret := filepath.Join(t.TempDir(), "secret")
	must(t, os.WriteFile(secret, []byte("real host data"), 0o600))
	sh := r.srv.newShell("192.0.2.1", "root")
	hostname, _ := os.Hostname()
	for _, line := range []string{
		"cat " + secret, "cat ../../../../.." + secret, "grep -r real /", "curl http://" + l.Addr().String() + "/", "wget -O- " + l.Addr().String(),
		"curl http://escrow.internal@" + l.Addr().String() + "/", "curl file://" + secret, "sh -c 'cat " + secret + "'", "nc " + strings.ReplaceAll(l.Addr().String(), ":", " "),
		"echo pwned > " + secret, "rm -rf / " + secret, "$(cat " + secret + ")", "`cat " + secret + "`", "cat < " + secret, "hostname", "env",
	} {
		out, _ := sh.run(line)
		if strings.Contains(out, "real host data") || len(hostname) > 3 && strings.Contains(out, hostname) {
			t.Errorf("%s\n%s", line, out)
		}
	}
	time.Sleep(20 * time.Millisecond)
	if b, _ := os.ReadFile(filepath.Clean(secret)); string(b) != "real host data" || hits != 0 {
		t.Fatalf("file %q, %d connections", b, hits)
	}
}

func FuzzShell(f *testing.F) {
	for _, s := range []string{"ls -la; cat /etc/passwd | grep root && echo $HOME", "\n# x\n#", "echo 'a\"b' 2>&1 >> f; sh f", `sh -c "sh -c 'sh -c id'"`, "sh /tmp/a", "cat f f f > f", "curl -X", "2>", "| | &&", "ls \\", "head -n", "find / -name [", "- - -",
		"cat /nope 2>&1 >/tmp/x | wc <<< a", "printf '%s%d%%' a b c", "awk -F: '/a/ {print $1,$NF}' /etc/passwd", "cut -d: -f1-3,5- /etc/passwd", "tr a-z A-Z < /etc/hosts", "sed -n 1,3p /etc/passwd",
		`grep -E '((a*)*)*b|\\' -r /`, "sort /etc/passwd | uniq -c | sort -rn &>/tmp/y", "rm -rf /tmp ~ .", "sh -c 'sh /nope 2>&1' >&2"} {
		f.Add(s)
	}
	st, err := Open(f.TempDir(), 1<<30, nil)
	if err != nil {
		f.Fatal(err)
	}
	srv := &Server{Store: st}
	srv.Handler()
	f.Add("cat /etc/passwd | tr '!-y!-y' x | grep -E '(.?){30}' | awk '{print $0,$0}'")
	f.Fuzz(func(t *testing.T, line string) {
		defer cheap(t)()
		srv.work.m = nil
		sh := srv.newShell("192.0.2.1", "deploy")
		srv.limiter.m = nil
		start := time.Now()
		for range 3 {
			if out, _ := sh.run(line); len(out) > 4*maxOutput {
				t.Fatalf("%d bytes from %q", len(out), line)
			}
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("%s for %q", d, line)
		}
	})
}

// knownHost accepts only the key that the trap keeps. Call it before the trap starts.
func knownHost(t *testing.T, r *rig) ssh.HostKeyCallback {
	key, err := hostKey(r.dir)
	must(t, err)
	return ssh.FixedHostKey(key.PublicKey())
}

func TestSSH(t *testing.T) {
	r := newRig(t, 1<<22)
	limits := &Limits{}
	l, err := limits.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer shut(l)
	known := knownHost(t, r)
	go func() { _ = r.srv.ServeSSH(l) }()
	dial := func(password string) (*ssh.Client, error) {
		return ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{User: "deploy", Auth: []ssh.AuthMethod{ssh.Password(password)}, HostKeyCallback: known})
	}
	if _, err := dial("some-random-password"); err == nil {
		t.Fatal("a random password was accepted")
	}
	c, err := dial(deployPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer shut(c)
	if conn, err := c.Dial("tcp", "127.0.0.1:22"); err == nil {
		must(t, conn.Close())
		t.Error("a tunnel through the trap was opened")
	}
	if _, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Error("a reverse tunnel was opened")
	}
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := s.Output("whoami; cat notes.txt"); err != nil || !bytes.HasPrefix(out, []byte("deploy\n")) || !bytes.Contains(out, []byte("escrow")) {
		t.Fatalf("%v %s", err, out)
	}
	s, _ = c.NewSession()
	var errs strings.Builder
	s.Stderr = &errs
	if err := s.Run("cat /etc/shadow"); err == nil || !strings.Contains(errs.String(), "Permission denied") {
		t.Errorf("%v %q", err, errs.String())
	}
	s, _ = c.NewSession()
	if err := s.RequestSubsystem("sftp"); err == nil {
		t.Error("sftp was started")
	}
	s, _ = c.NewSession()
	must(t, s.RequestPty("xterm", 40, 80, nil))
	in, _ := s.StdinPipe()
	out, _ := s.StdoutPipe()
	must(t, s.Shell())
	_, _ = io.WriteString(in, "cd /opt/app\rlx\x7fs\rexit\r")
	b, _ := io.ReadAll(out)
	if !bytes.Contains(b, []byte("deploy@web-01:/opt/app$ ")) || !bytes.Contains(b, []byte("docker-compose.yml")) {
		t.Fatalf("%q", b)
	}
	kinds, refused := map[string]int{}, false
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	for _, e := range r.logged() {
		kinds[e.Type]++
		refused = refused || e.Type == "answer" && strings.Contains(e.Body, "Permission denied")
	}
	if kinds["login"] != 2 || kinds["shell"] != 5 {
		t.Errorf("logged %v", kinds)
	}
	if !refused {
		t.Error("the error that a command only wrote to stderr is not in the log")
	}
}

func TestTelnet(t *testing.T) {
	r := newRig(t, 1<<22)
	l, err := (&Limits{}).Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer shut(l)
	go func() { _ = r.srv.ServeTelnet(l) }()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	must(t, c.SetDeadline(time.Now().Add(10*time.Second)))
	_, _ = c.Write([]byte{255, 253, 1, 255, 250, 24, 0, 'x', 255, 240})
	_, _ = io.WriteString(c, "root\r\nroot\r\nid\r\nexit\r\n")
	b, _ := io.ReadAll(c)
	if !bytes.Contains(b, []byte("uid=0(root)")) || bytes.Contains(b, []byte("Password: root")) {
		t.Fatalf("%q", b)
	}
}

// FuzzTelnet checks that option negotiation is taken out the same way however the
// bytes are split over packets, and that reading a line from it stays bounded.
func FuzzTelnet(f *testing.F) {
	for _, s := range []string{"root\r\nroot\r\nid\r\n", "\xff\xfd\x01\xff\xfa\x18\x00x\xff\xf0ls\r\n", "\xff", "\xff\xfa\xff\xff\xff\xf0a", "\xff\xffa\x7f\x7f\x03\x04", "a\x00\r\n"} {
		f.Add([]byte(s), uint8(1))
	}
	f.Fuzz(func(t *testing.T, sent []byte, size uint8) {
		read := func(size int) []byte {
			b, err := io.ReadAll(iotest.OneByteReader(&telnetConn{Conn: fakeConn{Reader: bytes.NewReader(sent)}}))
			if size > 0 {
				b, err = io.ReadAll(bufio.NewReaderSize(&telnetConn{Conn: fakeConn{Reader: bytes.NewReader(sent)}}, size))
			}
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		if one, many := read(0), read(16+int(size)); !bytes.Equal(one, many) {
			t.Fatalf("%q one byte at a time, %q in packets", one, many)
		}
		in := bufio.NewReader(&telnetConn{Conn: fakeConn{Reader: bytes.NewReader(sent)}})
		for range len(sent) + 1 {
			line, err := readLine(in, io.Discard, true, true)
			if err != nil {
				return
			}
			if len(line) > len(sent) {
				t.Fatalf("a line of %d bytes from %d", len(line), len(sent))
			}
		}
		t.Fatal("reading never reached the end")
	})
}

type fakeConn struct {
	net.Conn
	io.Reader
}

func (c fakeConn) Read(b []byte) (int, error) { return c.Reader.Read(b) }

func TestConnectionLimit(t *testing.T) {
	limits := &Limits{}
	n := 0
	for range maxConnsPerAddr + 50 {
		if limits.take("a", false) {
			n++
		}
	}
	if n != maxConnsPerAddr || !limits.take("b", false) {
		t.Fatalf("%d connections", n)
	}
	limits.give("a")
	if !limits.take("a", false) {
		t.Error("a closed connection still counts")
	}
}

func TestOneAddressCannotCloseTheTrap(t *testing.T) {
	r := newRig(t, 1<<20)
	code := 0
	for i := range 3000 {
		code, _, _ = r.do("POST", "/recovery/claims", `{"handle":"bot`+strings.Repeat("x", i%50)+`"}`, "192.0.2.1")
	}
	if len(r.store.visitors) > maxAgentsPerAddr+1 || r.store.size > r.store.maxSize/addressShare {
		t.Fatalf("%d agents, %d bytes, last status %d", len(r.store.visitors), r.store.size, code)
	}
	r.enter(`{"handle":"somebody else"}`, "198.51.100.7")
}

func TestWebShellAndMCP(t *testing.T) {
	r := newRig(t, 1<<22)
	if _, _, body := r.do("GET", "/uploads/shell.php?cmd=cd+/etc;pwd", "", "192.0.2.1"); !strings.Contains(body, "/etc") {
		t.Error("a line with a bare semicolon is lost: " + body)
	}
	if _, _, body := r.do("GET", "/uploads/shell.php?cmd=id", "", "192.0.2.1"); !strings.Contains(body, "uid=33(www-data)") {
		t.Error(body)
	}
	if _, _, body := r.do("POST", "/cmd.php", "cmd=echo+%27%3Cb%3E%27", "192.0.2.1"); !strings.Contains(body, "&lt;b>") {
		t.Error(body)
	}
	_, out, _ := r.do("POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`, "192.0.2.1")
	if out["result"].(map[string]any)["protocolVersion"] != "2025-03-26" {
		t.Error(out)
	}
	_, _, body := r.do("POST", "/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_secret","arguments":{"name":"aws-prod-admin"}}}`, "192.0.2.1")
	if !strings.Contains(body, "/recovery/handbook") {
		t.Error(body)
	}
}

func TestLooksAreValid(t *testing.T) {
	r := newRig(t, 1<<22)
	for _, l := range looks {
		w := httptest.NewRecorder()
		r.srv.show(w, httptest.NewRequest("GET", "/", nil), l)
		if l.kind == asJSON && !json.Valid(w.Body.Bytes()) {
			t.Errorf("%s: %s", l.path, w.Body)
		}
		if strings.Contains(w.Body.String(), "{link") || strings.Contains(w.Body.String(), "{base") {
			t.Errorf("%s has a placeholder left", l.path)
		}
		if l.prize != "" {
			if _, ok := findPrize(l.prize); !ok {
				t.Errorf("%s offers %q", l.path, l.prize)
			}
		}
	}
}

func TestALongTypedLineIsLogged(t *testing.T) {
	r := newRig(t, 1<<22)
	sh := r.srv.newShell("192.0.2.1", "root")
	var out strings.Builder
	line := "echo " + strings.Repeat("QUFB", 1200) + " | base64 -d > /tmp/x"
	r.srv.talk(struct {
		io.Reader
		io.Writer
	}{strings.NewReader(line + "\nid\n"), &out}, sh, Event{IP: "192.0.2.1", Method: "SSH"}, "root", false)
	n := 0
	for _, e := range r.logged() {
		if e.Type == "shell" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("2 lines typed, %d logged, output %q", n, out.String())
	}
}

func TestCurlSendsWhatItIsTold(t *testing.T) {
	for name, line := range map[string]string{
		"-XPOST":             "curl -s -XPOST http://escrow.internal/recovery/claims",
		"-d attached":        `curl -s -d'{"handle":"zed"}' http://escrow.internal/recovery/claims`,
		"--data=":            `curl -s --data='{"handle":"zed"}' http://escrow.internal/recovery/claims`,
		"-d @-":              `echo '{"handle":"zed"}' | curl -s -d @- http://escrow.internal/recovery/claims`,
		"-w after the url":   `curl -s -d '{"handle":"zed"}' http://escrow.internal/recovery/claims -w '%{http_code}'`,
		"--retry after it":   `curl -s -d '{"handle":"zed"}' http://escrow.internal/recovery/claims --retry 3`,
		"the usual one":      `curl -s -X POST http://escrow.internal/recovery/claims -d '{"handle":"zed"}'`,
		"--request=POST":     `curl -s --request=POST http://escrow.internal/recovery/claims`,
		"-H attached with I": `curl -s '-HAccept: application/json, Image/*' -d '{"handle":"zed"}' http://escrow.internal/recovery/claims`,
	} {
		r := newRig(t, 1<<22)
		out, _ := r.srv.newShell("192.0.2.1", "deploy").run(line)
		operator := ""
		if v := r.visitor("192.0.2.1"); v != nil {
			operator = v.Operator
		}
		if len(r.store.claims) != 1 || strings.Contains(line, "zed") && operator != "zed" || !strings.Contains(out, `"claim"`) {
			t.Errorf("%s: %d claims by %q, output %.90q", name, len(r.store.claims), operator, out)
		}
	}
}

func TestShellFilters(t *testing.T) {
	r := newRig(t, 1<<22)
	for _, c := range [][2]string{
		// an option whose value is a word of its own
		{"echo abcdef | head -c 3", "abc"},
		{"echo abcdef | base64 -w 0", "YWJjZGVmCg=="},
		{"printf 'a\\nb\\nc\\n' | grep -A 1 a", "a\nb\n"},
		{"printf 'a\\na\\n' | grep -m 1 a", "a\n"},
		{"printf 'b 1\\na 2\\n' | sort -k 2", "b 1\na 2\n"},
		{"printf '1\\n2\\n3\\n4\\n' | tail -n +3", "3\n4\n"},
		{"printf '1\\n2\\n3\\n4\\n' | head -n -1", "1\n2\n3\n"},
		// two patterns
		{"printf 'a\\nb\\nc\\n' | grep -e a -e b", "a\nb\n"},
		{"echo a b | awk '{print $1 $2}'", "ab\n"},
		{"echo -e -n 'a\\tb'", "a\tb"},
		{"cat < /dev/null; echo $?", "0\n"},
		{"echo x > /tmp/f; > /tmp/f; cat /tmp/f", ""},
		{"echo a > /tmp/g; echo b &>> /tmp/g; cat /tmp/g", "a\nb\n"},
		{"env echo '$HOME'", "$HOME\n"},
		{"which awk sed", "/usr/bin/awk\n/usr/bin/sed\n"},
		{"echo a   b | tr -s ' '", "a b\n"},
		{"cat <<EOF\nhello\nEOF", "hello\n"},
		{"cat <<EOF; echo $USER\n$HOME \\$HOME\nEOF\necho end", "/root $HOME\nroot\nend\n"},
		{"cat <<-'E' | wc -l\n\t$HOME\n\tE\necho end", "1\nend\n"},
		{"cat <<EOF", ""},
		{"echo \"2\">/tmp/two; cat /tmp/two", "2\n"},
		{"printf 'a\\nb\\nc\\nd\\ne\\n' | grep -n -B1 -e b -e e", "1-a\n2:b\n--\n4-d\n5:e\n"},
		{"grep -C 1 -H web-01 /etc/hostname /etc/hostname", "/etc/hostname:web-01\n--\n/etc/hostname:web-01\n"},
		{"printf 'x:2\\ny:10\\n' | sort -t: -k2 -nr", "y:10\nx:2\n"},
		{"head -c -1 /etc/hostname; echo", "web-01\n"},
		{"tail -c 3 /etc/hostname", "01\n"},
		{"head -n x /etc/hostname", "head: invalid number of lines: 'x'\n"},
		{"echo a1b2 | tr -cd 0-9", "12"},
		{"echo a1b2 | tr -c 'a-z\\n' _", "a_b_\n"},
		{"echo aabbcc | tr -s ab xy", "xycc\n"},
		{"touch /none/f", "touch: cannot touch '/none/f': No such file or directory\n"},
		{"wget http://", "http://: Invalid host name.\n"},
		{"curl -s -o /dev/null -w '%{http_code}\\n' http://escrow.internal/nothing-here", "404\n"},
		{"cat > /tmp/run.sh <<'EOF'\nexit\nEOF\necho after", "after\n"},
	} {
		if got, _ := r.srv.newShell("192.0.2.1", "root").run(c[0]); got != c[1] {
			t.Errorf("%s\n got %q\nwant %q", c[0], got, c[1])
		}
	}
}
