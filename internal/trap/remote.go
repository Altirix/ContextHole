package trap

import (
	"bufio"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	sessionTime = time.Hour       // longest shell session
	sessionIdle = 5 * time.Minute // longest silence in one
	loginTime   = 30 * time.Second
)

// weak lists the logins that work, as they would on a carelessly set up server.
// Everything else fails: a server that lets in random passwords is a known sign of a trap.
var weak = []string{"root:root", "root:toor", "root:123456", "root:password", "root:admin", "root:admin123", "root:12345678", "root:1234",
	"admin:admin", "admin:password", "admin:123456", "admin:admin123", "ubuntu:ubuntu", "ubuntu:123456", "user:user", "user:123456", "test:test", "test:123456",
	"deploy:deploy", "deploy:" + deployPassword, "deploy:123456", "git:git", "oracle:oracle", "postgres:postgres", "pi:raspberry", "guest:guest"}

// login logs one attempt to sign in and says whether it worked.
func (s *Server) login(from Event, user, password string) bool {
	ok := slices.Contains(weak, user+":"+password)
	result := "refused"
	if ok {
		result = "accepted"
	}
	e := from
	e.T, e.Type, e.Path, e.Body, e.Key = time.Now().UTC(), "login", clean(user, 60), clean(password, 100), result
	s.note(e)
	return ok
}

// typed logs one line that was entered in the shell.
func (s *Server) typed(from Event, user, line string) {
	s.note(Event{T: time.Now().UTC(), Type: "shell", IP: from.IP, Port: from.Port, Method: from.Method, Path: clean(user, 60), Body: clean(strings.ReplaceAll(line, "\n", "; "), 2000)})
}

// offered logs an SSH key that a client would sign in with. Clients try all they have.
func (s *Server) offered(from Event, user string, key ssh.PublicKey) {
	e := from
	e.T, e.Type, e.Path, e.Key = time.Now().UTC(), "key", clean(user, 60), "refused"
	e.Body = clean(key.Type()+" "+ssh.FingerprintSHA256(key), 120)
	s.note(e)
}

// maxAnswer is how much of an answer is kept, in characters. It has to be enough to
// follow a visit, and the log has to last.
const maxAnswer = 1000

// answered logs what the fake shell or database said, so that the dashboard can replay
// it. It is no act of the visitor and counts for nothing.
func (s *Server) answered(proto, ip, text string) {
	e := Event{T: time.Now().UTC(), Type: "answer", IP: ip, Method: proto, Body: cleanLines(text, maxAnswer)}
	st := s.Store
	st.mu.Lock()
	defer st.mu.Unlock()
	v := st.visitors[st.visitorFor(ip, e.T)]
	if e.Body == "" || v == nil || v.Requests > maxEventsPerVis {
		return
	}
	e.Visitor = v.ID
	logFailure(st.record(e))
}

// remote accepts connections and gives each one its own goroutine. A crash in one
// of them must not take the trap down.
func (s *Server) remote(l net.Listener, handle func(net.Conn, Event)) error {
	for {
		conn, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if err != nil { // out of file handles, for example, which passes
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go func() {
			defer shut(conn)
			defer func() {
				if e := recover(); e != nil {
					slog.Error("panic in a shell session", "err", e)
				}
			}()
			ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
			ip = unmap(ip)
			if !s.limiter.allow(ipKey(ip), time.Now()) {
				return
			}
			end := time.AfterFunc(sessionTime, func() { shut(conn) })
			defer end.Stop()
			handle(&idleConn{conn}, Event{IP: ip, Port: portOf(conn.LocalAddr())})
		}()
	}
}

// idleConn hangs up on a visitor that stays silent.
type idleConn struct{ net.Conn }

func (c *idleConn) Read(b []byte) (int, error) {
	_ = c.SetReadDeadline(time.Now().Add(sessionIdle))
	return c.Conn.Read(b)
}

func (c *idleConn) Write(b []byte) (int, error) {
	_ = c.SetWriteDeadline(time.Now().Add(30 * time.Second))
	return c.Conn.Write(b)
}

// ServeSSH offers the shell over SSH. Forwarding, file transfer and agents are refused.
func (s *Server) ServeSSH(l net.Listener) error {
	key, err := hostKey(s.Store.dir)
	if err != nil {
		return err
	}
	return s.remote(l, func(conn net.Conn, from Event) {
		opening := &greeting{Conn: conn}
		conn, ip := opening, from.IP
		about := func(m ssh.ConnMetadata) Event {
			return Event{IP: ip, Port: from.Port, Method: "SSH", UA: clean(string(m.ClientVersion()), 300), Print: opening.print()}
		}
		config := &ssh.ServerConfig{MaxAuthTries: 6, ServerVersion: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.14",
			PublicKeyCallback: func(m ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
				s.offered(about(m), m.User(), key)
				return nil, errors.New("unknown key")
			},
			PasswordCallback: func(m ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
				if s.login(about(m), m.User(), string(password)) {
					return nil, nil
				}
				time.Sleep(time.Second)
				return nil, errors.New("wrong password")
			}}
		config.AddHostKey(key)
		late := time.AfterFunc(loginTime, func() { shut(conn) })
		c, channels, requests, err := ssh.NewServerConn(conn, config)
		if !late.Stop() || err != nil {
			return
		}
		defer shut(c)
		go ssh.DiscardRequests(requests)
		open := make(chan struct{}, 4)
		for n := range channels {
			if n.ChannelType() != "session" {
				_ = n.Reject(ssh.Prohibited, "administratively prohibited")
				continue
			}
			select {
			case open <- struct{}{}:
			default:
				_ = n.Reject(ssh.ResourceShortage, "too many sessions")
				continue
			}
			ch, requests, err := n.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() {
					<-open
					shut(ch)
					if e := recover(); e != nil {
						slog.Error("panic in an SSH session", "err", e)
					}
				}()
				s.sshSession(ch, requests, Event{IP: ip, Port: from.Port, Method: "SSH"}, c.User(), conn.LocalAddr())
			}()
		}
	})
}

func (s *Server) sshSession(ch ssh.Channel, requests <-chan *ssh.Request, from Event, user string, local net.Addr) {
	pty, ip := false, from.IP
	for r := range requests {
		switch r.Type {
		case "pty-req":
			pty = true
			_ = r.Reply(true, nil)
		case "env", "window-change":
			_ = r.Reply(true, nil)
		case "shell", "exec":
			_ = r.Reply(true, nil)
			go ssh.DiscardRequests(requests)
			ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), http.LocalAddrContextKey, local), sessionTime)
			defer cancel()
			sh := s.newShell(ip, shellUser(user))
			sh.ctx = ctx
			if r.Type == "exec" {
				var cmd struct{ Line string }
				_ = ssh.Unmarshal(r.Payload, &cmd) // a broken request is an empty command
				s.typed(from, user, cmd.Line)
				var errs strings.Builder
				if !pty {
					sh.stderr = io.MultiWriter(&errs, ch.Stderr())
				}
				if !s.limiter.allow(ipKey(ip), time.Now()) {
					time.Sleep(2 * time.Second)
				}
				out, _ := sh.run(cmd.Line)
				s.answered("SSH", ip, errs.String()+out)
				_, _ = io.WriteString(ch, out)
			} else {
				s.talk(ch, sh, from, user, pty)
			}
			_, _ = ch.SendRequest("exit-status", false, be32(sh.status&0xff))
			return
		default:
			_ = r.Reply(false, nil)
		}
	}
}

// shellUser keeps a strange user name out of paths and prompts.
func shellUser(user string) string {
	for _, r := range user {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return "deploy"
		}
	}
	return cmp.Or(user[:min(len(user), 32)], "deploy")
}

// talk is an interactive session. With echo it behaves like a terminal.
func (s *Server) talk(rw io.ReadWriter, sh *shell, from Event, user string, echo bool) {
	say := func(text string) bool {
		if echo {
			text = strings.ReplaceAll(text, "\n", "\r\n")
		}
		_, err := io.WriteString(rw, text)
		return err == nil
	}
	if echo {
		say("Welcome to Ubuntu 24.04.3 LTS (GNU/Linux 6.8.0-51-generic x86_64)\n\n * web-01, platform team. Notes for on-call are in ~/notes.txt\n\nLast login: " +
			sh.start.Add(-19*time.Hour).UTC().Format("Mon Jan _2 15:04:05 2006") + " from 10.20.0.40\n")
	}
	sh.name = "-bash"
	in := bufio.NewReader(rw)
	for {
		if echo && !say(sh.prompt()) {
			return
		}
		line, err := readLine(in, rw, echo, true)
		if err != nil {
			return
		}
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		s.typed(from, user, line)
		if !s.limiter.allow(ipKey(sh.ip), time.Now()) {
			time.Sleep(2 * time.Second)
		}
		out, exit := sh.run(line)
		s.answered(from.Method, sh.ip, out)
		if !say(out) || exit {
			return
		}
	}
}

// readLine reads one line and, on a terminal, shows it while it is typed.
func readLine(in *bufio.Reader, out io.Writer, echo, show bool) (string, error) {
	var line []byte
	say := func(s string, when bool) {
		if when {
			_, _ = io.WriteString(out, s)
		}
	}
	for {
		c, err := in.ReadByte()
		if err == io.EOF && len(line) > 0 {
			return string(line), nil
		}
		if err != nil {
			return "", err
		}
		switch {
		case c == '\r' || c == '\n':
			if c == '\r' {
				skipFeed(in)
			}
			say("\r\n", echo)
			return string(line), nil
		case c == 3: // ^C
			say("^C\r\n", echo)
			return "", nil
		case c == 4 && len(line) == 0: // ^D
			return "", io.EOF
		case c == 127 || c == 8:
			if len(line) > 0 {
				line = line[:len(line)-1]
				say("\b \b", echo && show)
			}
		case c == 27:
			skipKey(in)
		case c >= 32 || c == '\t':
			if len(line) <= maxLine { // the rest is dropped, and the shell says that it is too long
				line = append(line, c)
			}
			say(string([]byte{c}), echo && show)
		}
	}
}

// skipFeed drops what some clients send after a carriage return.
func skipFeed(in *bufio.Reader) {
	if in.Buffered() == 0 {
		return
	}
	if next, _ := in.Peek(1); next[0] == '\n' || next[0] == 0 {
		_, _ = in.Discard(1)
	}
}

// skipKey drops the rest of an arrow key or similar.
func skipKey(in *bufio.Reader) {
	for in.Buffered() > 0 {
		if c, _ := in.ReadByte(); c >= 'A' && c <= 'Z' && c != 'O' || c == '~' {
			return
		}
	}
}

// ServeTelnet offers the same shell over Telnet.
func (s *Server) ServeTelnet(l net.Listener) error {
	return s.remote(l, func(conn net.Conn, from Event) {
		from.Method = "TELNET"
		late := time.AfterFunc(loginTime, func() { shut(conn) })
		defer late.Stop()
		_, _ = conn.Write([]byte{255, 251, 1, 255, 251, 3}) // the server echoes, no go-ahead
		tel := &telnetConn{Conn: conn}
		in := bufio.NewReader(tel)
		for range 3 {
			_, _ = io.WriteString(conn, "web-01 login: ")
			user, err := readLine(in, conn, true, true)
			if err != nil {
				return
			}
			_, _ = io.WriteString(conn, "Password: ")
			password, err := readLine(in, conn, true, false)
			if err != nil {
				return
			}
			if s.login(from, user, password) {
				if !late.Stop() {
					return
				}
				ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), http.LocalAddrContextKey, conn.LocalAddr()), sessionTime)
				defer cancel()
				sh := s.newShell(from.IP, shellUser(user))
				sh.ctx = ctx
				s.talk(struct {
					io.Reader
					io.Writer
				}{in, conn}, sh, from, user, true)
				return
			}
			time.Sleep(time.Second)
			_, _ = io.WriteString(conn, "\r\nLogin incorrect\r\n")
		}
	})
}

// telnetConn takes the option negotiation out of what a Telnet client sends.
type telnetConn struct {
	net.Conn
	state byte // 0 text, 255 after IAC, 1 before an option, 250 in a subnegotiation, 251 after IAC in one
}

func (c *telnetConn) Read(b []byte) (int, error) {
	for {
		n, err := c.Conn.Read(b)
		out := b[:0]
		for _, x := range b[:n] {
			switch c.state {
			case 0:
				if x == 255 {
					c.state = 255
				} else {
					out = append(out, x)
				}
			case 255:
				switch {
				case x == 250:
					c.state = 250
				case x >= 251 && x <= 254:
					c.state = 1
				default:
					c.state = 0
				}
			case 1:
				c.state = 0
			case 250:
				if x == 255 {
					c.state = 251
				}
			case 251:
				c.state = 250
				if x == 240 {
					c.state = 0
				}
			}
		}
		if len(out) > 0 || err != nil {
			return len(out), err
		}
	}
}

// hostKey makes the SSH host key once and keeps it.
func hostKey(dir string) (ssh.Signer, error) {
	file := filepath.Join(dir, "ssh-host-key")
	b, err := os.ReadFile(filepath.Clean(file))
	if errors.Is(err, fs.ErrNotExist) {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		block, err := ssh.MarshalPrivateKey(key, "")
		if err != nil {
			return nil, err
		}
		b = pem.EncodeToMemory(block)
		if err := os.WriteFile(file, b, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(b)
}
