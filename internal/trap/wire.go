package trap

import (
	"bytes"
	"cmp"
	"context"
	"crypto/md5" //nolint:gosec // HASSH is defined with it
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// What a client gives away before it asks for anything: the order of its headers and the
// way it opens TLS or SSH. Tools differ in these, and rarely think of hiding them.

const (
	maxHead      = 8 << 10 // bytes kept of a connection, to read the headers or the SSH greeting in
	maxHeaders   = 40      // headers logged of one request
	maxHeaderLog = 2000    // characters they may take together
	maxSent      = 20      // different sets of headers logged for one visitor
	maxSSHKeys   = 20      // keys logged for one visitor
)

// webConn is a connection of the web side that remembers the last bytes it read. Go forgets
// the order in which headers came.
type webConn struct {
	net.Conn
	hello *hello // with TLS

	mu   sync.Mutex
	last []byte
}

// hello is the connection under TLS, with the fingerprint of the client.
type hello struct {
	net.Conn
	ja4 string
}

type webListener struct {
	net.Listener
	config *tls.Config
}

// Web wraps a listener for the web side, with TLS if there is a config.
func Web(l net.Listener, config *tls.Config) net.Listener {
	if config != nil {
		config = config.Clone()
		config.GetConfigForClient = func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			if h, ok := info.Conn.(*hello); ok && h.ja4 == "" {
				h.ja4 = ja4(info)
			}
			return nil, nil // the same settings for everybody
		}
	}
	return &webListener{l, config}
}

func (l *webListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if l.config == nil {
		return &webConn{Conn: c}, nil
	}
	h := &hello{Conn: c}
	return &webConn{Conn: tls.Server(h, l.config), hello: h}, nil
}

func (w *webConn) Read(b []byte) (int, error) {
	n, err := w.Conn.Read(b)
	if bad := (tls.RecordHeaderError{}); errors.As(err, &bad) && bad.Conn != nil && httpStart(bad.RecordHeader[:]) {
		const page = "<html>\r\n<head><title>400 The plain HTTP request was sent to HTTPS port</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<center>The plain HTTP request was sent to HTTPS port</center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
		_, _ = fmt.Fprintf(bad.Conn, "HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(page), page)
		return n, io.EOF
	}
	w.mu.Lock()
	w.last = append(w.last, b[:n]...)
	if len(w.last) > maxHead {
		w.last = slices.Clone(w.last[len(w.last)-maxHead:])
	}
	w.mu.Unlock()
	return n, err
}

func httpStart(b []byte) bool {
	return slices.ContainsFunc([]string{"GET /", "HEAD ", "POST ", "PUT /", "OPTIO", "DELET", "PATCH"}, func(s string) bool { return string(b) == s })
}

// names takes the header names of the request that begins with line, in the order and the
// spelling they came in. It returns nothing if they are not all there. A body can hold the
// same line, with other headers than the server read.
func (w *webConn) names(line string, read http.Header) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	at := len(w.last)
	for range 5 { // a body full of such lines is not worth more work
		if at = bytes.LastIndex(w.last[:at], []byte(line)); at < 0 {
			return nil
		}
		names, rest := namesAt(w.last[at:], line)
		if names != nil && !slices.ContainsFunc(names, func(n string) bool { return !wasRead(n, read) }) {
			w.last = slices.Clone(rest) // of the next request, some may be here already
			return names
		}
	}
	return nil
}

// wasRead reports whether the server read a header of that name. It keeps some elsewhere.
func wasRead(name string, read http.Header) bool {
	key := http.CanonicalHeaderKey(strings.TrimSpace(name))
	return read[key] != nil || key == "Host" || key == "Transfer-Encoding" || key == "Trailer"
}

func namesAt(b []byte, line string) (names []string, rest []byte) {
	head, rest, whole := bytes.Cut(b, []byte("\r\n\r\n"))
	if !whole {
		if head, rest, whole = bytes.Cut(b, []byte("\n\n")); !whole {
			return nil, nil
		}
	}
	names = []string{}
	for l := range bytes.Lines(head) {
		if name, _, ok := bytes.Cut(l, []byte(":")); ok && !bytes.HasPrefix(l, []byte(line)) {
			names = append(names, string(name))
		}
	}
	return names, rest
}

type wireKey struct{}

// KeepWire is the ConnContext of the web server, so that a request finds its connection.
func KeepWire(ctx context.Context, c net.Conn) context.Context {
	if w, ok := c.(*webConn); ok {
		return context.WithValue(ctx, wireKey{}, w)
	}
	return ctx
}

func wireOf(r *http.Request) *webConn {
	if r.Context().Value(hopKey{}) != nil {
		return nil // the trap asks itself, and the headers are its own
	}
	w, _ := r.Context().Value(wireKey{}).(*webConn)
	return w
}

// portOf is the port of the trap that a request or a connection came in on.
func portOf(a net.Addr) int {
	if a == nil {
		return 0
	}
	_, port, _ := net.SplitHostPort(a.String())
	n, _ := strconv.Atoi(port)
	return n
}

var (
	// Headers that hold a login, by name or by what is in them. Only that they came is kept.
	secretName  = regexp.MustCompile(`(?i)cookie|auth|token|secret|passw|pwd|session|credential|signature|jwt|csrf|api-?key|access-?key|private`)
	secretValue = regexp.MustCompile(`(?i)\b(bearer|basic|digest|negotiate|ntlm|token|apikey)\s+\S|\beyJ[A-Za-z0-9_-]{8}|://[^/\s@]*@|-----BEGIN`)
)

// Every header of every request is looked at, and most need no regexp to see that they are
// harmless. Each match of the two above has one of these words in it.
var (
	secretNames  = []string{"cookie", "auth", "token", "secret", "passw", "pwd", "session", "credential", "signature", "jwt", "csrf", "key", "private"}
	secretValues = []string{"bearer", "basic", "digest", "negotiate", "ntlm", "token", "apikey", "eyj", "://", "-----begin"}
)

func holds(re *regexp.Regexp, words []string, s string) bool {
	if plain(s) { // others have letters that only the regexp takes for these
		low := strings.ToLower(s)
		if !slices.ContainsFunc(words, func(w string) bool { return strings.Contains(low, w) }) {
			return false
		}
	}
	return re.MatchString(s)
}

// headersOf lists the headers of a request in the order they came, as "Name: value".
func headersOf(r *http.Request, w *webConn) []string {
	var names []string
	if w != nil {
		names = w.names(r.Method+" "+r.RequestURI+" HTTP/", r.Header)
	}
	if names == nil {
		names = []string{"Host"}
		for name := range r.Header {
			names = append(names, name)
		}
		slices.Sort(names)
	}
	out, size := []string{}, 0
	seen := map[string]bool{}
	for _, name := range names {
		key := http.CanonicalHeaderKey(strings.TrimSpace(name))
		if seen[key] || len(out) >= maxHeaders {
			continue
		}
		seen[key] = true
		value := strings.Join(r.Header.Values(key), ", ")
		switch key {
		case "Host":
			value = r.Host
		case "Referer":
			value, _, _ = strings.Cut(value, "?")
		case "User-Agent", "Content-Length": // logged already, and different every time
			value = ""
		}
		line := clean(name, 60)
		if holds(secretName, secretNames, key) || holds(secretValue, secretValues, value) {
			line += ": (removed)"
		} else if value != "" {
			line += ": " + clean(value, 200)
		}
		if size += len(line); size > maxHeaderLog {
			break
		}
		out = append(out, line)
	}
	return out
}

// ja4 is the JA4 fingerprint of a TLS client, as FoxIO describes it (BSD licence).
func ja4(info *tls.ClientHelloInfo) string {
	grease := func(n uint16) bool { return n&0x0f0f == 0x0a0a && n>>8 == n&0xff }
	hexes := func(list []uint16) []string {
		out := []string{}
		for _, n := range list {
			if !grease(n) {
				out = append(out, fmt.Sprintf("%04x", n))
			}
		}
		return out
	}
	short := func(s string) string {
		if s == "" {
			return "000000000000"
		}
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:6])
	}
	var newest uint16
	for _, v := range info.SupportedVersions {
		if !grease(v) {
			newest = max(newest, v)
		}
	}
	version := cmp.Or(map[uint16]string{0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}[newest], "00")
	name := "i"
	if slices.Contains(info.Extensions, 0) {
		name = "d"
	}
	alpn := "00"
	if len(info.SupportedProtos) > 0 && info.SupportedProtos[0] != "" {
		p := info.SupportedProtos[0]
		letter := func(b byte) bool { return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }
		first, last := p[0], p[len(p)-1]
		if alpn = string([]byte{first, last}); !letter(first) || !letter(last) {
			alpn = fmt.Sprintf("%02x", first)[:1] + fmt.Sprintf("%02x", last)[1:]
		}
	}
	ciphers, all := hexes(info.CipherSuites), hexes(info.Extensions)
	kept := slices.DeleteFunc(slices.Clone(all), func(e string) bool { return e == "0000" || e == "0010" })
	slices.Sort(ciphers)
	slices.Sort(kept)
	signs := []uint16{}
	for _, s := range info.SignatureSchemes {
		signs = append(signs, uint16(s))
	}
	last := strings.Join(kept, ",")
	if s := hexes(signs); len(s) > 0 && last != "" {
		last += "_" + strings.Join(s, ",")
	}
	return fmt.Sprintf("t%s%s%02d%02d%s_%s_%s", version, name, min(len(ciphers), 99), min(len(all), 99), alpn, short(strings.Join(ciphers, ",")), short(last))
}

// greeting is an SSH connection that remembers how the client opened it.
type greeting struct {
	net.Conn
	mu   sync.Mutex
	head []byte
	mark string
}

func (g *greeting) Read(b []byte) (int, error) {
	n, err := g.Conn.Read(b)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.mark == "" && len(g.head) < maxHead {
		g.head = append(g.head, b[:min(n, maxHead-len(g.head))]...)
	}
	return n, err
}

// print is the fingerprint of the client. It is known once a login is tried.
func (g *greeting) print() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.mark == "" {
		if g.mark = "none"; g.head != nil {
			g.mark = cmp.Or(hassh(g.head), "none")
		}
		g.head = nil
	}
	if g.mark == "none" {
		return ""
	}
	return "hassh " + g.mark
}

// hassh is the HASSH fingerprint: which algorithms an SSH client offers, in its order.
func hassh(head []byte) string {
	for {
		line, rest, ok := bytes.Cut(head, []byte("\n"))
		if !ok {
			return ""
		}
		if head = rest; bytes.HasPrefix(line, []byte("SSH-")) {
			break
		}
	}
	const cookie = 4 + 1 + 1 + 16 // after the length, the padding and the kind of message
	if len(head) < cookie || head[5] != 20 {
		return ""
	}
	if size := binary.BigEndian.Uint32(head); uint64(size)+4 < uint64(len(head)) {
		head = head[:max(int(size)+4, cookie)]
	}
	head = head[cookie:]
	var lists []string
	for range 8 { // key exchange, host key, and then each for both directions: cipher, MAC, compression
		if len(head) < 4 {
			return ""
		}
		n := binary.BigEndian.Uint32(head)
		if head = head[4:]; uint64(n) > uint64(len(head)) {
			return ""
		}
		lists, head = append(lists, string(head[:n])), head[n:]
	}
	h := md5.Sum([]byte(strings.Join([]string{lists[0], lists[2], lists[4], lists[6]}, ";"))) //nolint:gosec // that is how HASSH is defined
	return hex.EncodeToString(h[:])
}
