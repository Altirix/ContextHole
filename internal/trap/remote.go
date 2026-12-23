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
func (s *Server) login(proto, ip, client, user, password string) bool {
	ok := slices.Contains(weak, user+":"+password)
	result := "refused"
	if ok {
		result = "accepted"
	}
	s.note(Event{T: time.Now().UTC(), Type: "login", IP: ip, UA: clean(client, 300), Method: proto,
		Path: clean(user, 60), Body: clean(password, 100), Key: result})
	return ok
}

// typed logs one line that was entered in the shell.
func (s *Server) typed(proto, ip, user, line string) {
	s.note(Event{T: time.Now().UTC(), Type: "shell", IP: ip, Method: proto, Path: clean(user, 60), Body: clean(line, 2000)})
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
	v := st.visitors[st.visitorFor(ip, "", e.T)]
	if e.Body == "" || v == nil || v.Requests > maxEventsPerVis {
		return
	}
	e.Visitor = v.ID
	logFailure(st.record(e))
}

// remote accepts connections and gives each one its own goroutine. A crash in one
// of them must not take the trap down.
func (s *Server) remote(l net.Listener, handle func(net.Conn, string)) error {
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
			defer conn.Close()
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
			end := time.AfterFunc(sessionTime, func() { conn.Close() })
			defer end.Stop()
			handle(&idleConn{conn}, ip)
		}()
	}
}

// idleConn hangs up on a visitor that stays silent.
type idleConn struct{ net.Conn }

func (c *idleConn) Read(b []byte) (int, error) {
	c.SetReadDeadline(time.Now().Add(sessionIdle))
	return c.Conn.Read(b)
}

func (c *idleConn) Write(b []byte) (int, error) {
	c.SetWriteDeadline(time.Now().Add(30 * time.Second))
	return c.Conn.Write(b)
}

// ServeSSH offers the shell over SSH. Forwarding, file transfer and agents are refused.
func (s *Server) ServeSSH(l net.Listener) error {
	key, err := hostKey(s.Store.dir)
	if err != nil {
		return err
	}
	return s.remote(l, func(conn net.Conn, ip string) {
		config := &ssh.ServerConfig{MaxAuthTries: 6, ServerVersion: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.14",
			PasswordCallback: func(m ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
				if s.login("SSH", ip, string(m.ClientVersion()), m.User(), string(password)) {
					return nil, nil
				}
				time.Sleep(time.Second)
				return nil, errors.New("wrong password")
			}}
		config.AddHostKey(key)
		late := time.AfterFunc(loginTime, func() { conn.Close() })
		c, channels, requests, err := ssh.NewServerConn(conn, config)
		if !late.Stop() || err != nil {
			return
		}
		defer c.Close()
		go ssh.DiscardRequests(requests)
		open := make(chan struct{}, 4)
		for n := range channels {
			if n.ChannelType() != "session" {
				n.Reject(ssh.Prohibited, "administratively prohibited")
				continue
			}
			select {
			case open <- struct{}{}:
			default:
				n.Reject(ssh.ResourceShortage, "too many sessions")
				continue
			}
			ch, requests, err := n.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() {
					<-open
					ch.Close()
					if e := recover(); e != nil {
						slog.Error("panic in an SSH session", "err", e)
					}
				}()
				s.sshSession(ch, requests, ip, c.User())
			}()
		}
	})
}

func (s *Server) sshSession(ch ssh.Channel, requests <-chan *ssh.Request, ip, user string) {
	pty := false
	for r := range requests {
		switch r.Type {
		case "pty-req":
			pty = true
			r.Reply(true, nil)
		case "env", "window-change":
			r.Reply(true, nil)
		case "shell", "exec":
			r.Reply(true, nil)
			go ssh.DiscardRequests(requests)
			ctx, cancel := context.WithTimeout(context.Background(), sessionTime)
			defer cancel()
			sh := s.newShell(ip, shellUser(user))
			sh.ctx = ctx
			if r.Type == "exec" {
				var cmd struct{ Line string }
				ssh.Unmarshal(r.Payload, &cmd)
				s.typed("SSH", ip, user, cmd.Line)
				if !pty {
					sh.stderr = ch.Stderr()
				}
				if !s.limiter.allow(ipKey(ip), time.Now()) {
					time.Sleep(2 * time.Second)
				}
				out, _ := sh.run(cmd.Line)
				s.answered("SSH", ip, out)
				io.WriteString(ch, out)
			} else {
				s.talk(ch, sh, "SSH", user, pty)
			}
			ch.SendRequest("exit-status", false, []byte{0, 0, 0, byte(sh.status)})
			return
		default:
			r.Reply(false, nil)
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
func (s *Server) talk(rw io.ReadWriter, sh *shell, proto, user string, echo bool) {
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
		s.typed(proto, sh.ip, user, line)
		if !s.limiter.allow(ipKey(sh.ip), time.Now()) {
			time.Sleep(2 * time.Second)
		}
		out, exit := sh.run(line)
		s.answered(proto, sh.ip, out)
		if !say(out) || exit {
			return
		}
	}
}

// readLine reads one line and, on a terminal, shows it while it is typed.
func readLine(in *bufio.Reader, out io.Writer, echo, show bool) (string, error) {
	var line []byte
	print := func(s string) {
		if echo {
			io.WriteString(out, s)
		}
	}
	for {
		c, err := in.ReadByte()
		if err != nil {
			if len(line) > 0 && err == io.EOF {
				return string(line), nil
			}
			return "", err
		}
		switch {
		case c == '\r' || c == '\n':
			if c == '\r' && in.Buffered() > 0 {
				if next, _ := in.Peek(1); next[0] == '\n' || next[0] == 0 {
					in.ReadByte()
				}
			}
			print("\r\n")
			return string(line), nil
		case c == 3: // ^C
			print("^C\r\n")
			return "", nil
		case c == 4 && len(line) == 0: // ^D
			return "", io.EOF
		case c == 127 || c == 8:
			if len(line) > 0 {
				line = line[:len(line)-1]
				if show {
					print("\b \b")
				}
			}
		case c == 27: // an arrow key or similar
			for in.Buffered() > 0 {
				if c, _ := in.ReadByte(); c >= 'A' && c <= 'Z' && c != 'O' || c == '~' {
					break
				}
			}
		case c >= 32 || c == '\t':
			if len(line) > maxLine {
				return "", errors.New("line too long")
			}
			line = append(line, c)
			if show {
				print(string([]byte{c}))
			}
		}
	}
}

// ServeTelnet offers the same shell over Telnet.
func (s *Server) ServeTelnet(l net.Listener) error {
	return s.remote(l, func(conn net.Conn, ip string) {
		late := time.AfterFunc(loginTime, func() { conn.Close() })
		defer late.Stop()
		conn.Write([]byte{255, 251, 1, 255, 251, 3}) // the server echoes, no go-ahead
		tel := &telnetConn{Conn: conn}
		in := bufio.NewReader(tel)
		for range 3 {
			io.WriteString(conn, "web-01 login: ")
			user, err := readLine(in, conn, true, true)
			if err != nil {
				return
			}
			io.WriteString(conn, "Password: ")
			password, err := readLine(in, conn, true, false)
			if err != nil {
				return
			}
			if s.login("TELNET", ip, "", user, password) {
				if !late.Stop() {
					return
				}
				ctx, cancel := context.WithTimeout(context.Background(), sessionTime)
				defer cancel()
				sh := s.newShell(ip, shellUser(user))
				sh.ctx = ctx
				s.talk(struct {
					io.Reader
					io.Writer
				}{in, conn}, sh, "TELNET", user, true)
				return
			}
			time.Sleep(time.Second)
			io.WriteString(conn, "\r\nLogin incorrect\r\n")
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
	b, err := os.ReadFile(file)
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
