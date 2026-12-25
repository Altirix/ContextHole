package trap

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The login that works. It is in the files that visitors steal, so they get
// something real out of their first find, without an escrow in between.
const (
	databaseUser    = "app_readonly"
	databaseBait    = "r3port-Vq7nTz2k"
	databaseName    = "platform"
	databaseVersion = "16.11 (Ubuntu 16.11-0ubuntu0.24.04.1)"

	maxMessage    = 16 << 10
	maxStatements = 64              // statements run from one simple-query message
	queryTime     = 3 * time.Second // what a statement timeout pretends to take
)

// ServeDatabase speaks enough of the PostgreSQL protocol for psql and the usual
// client libraries. There is no database behind it. Answers come from tables in
// memory, and nothing that a visitor sends is ever run.
func (s *Server) ServeDatabase(l net.Listener) error {
	return s.remote(l, func(conn net.Conn, from Event) {
		p := &pgConn{r: bufio.NewReader(conn), w: bufio.NewWriter(conn), status: 'I'}
		late := time.AfterFunc(loginTime, func() { shut(conn) })
		params, err := p.startup()
		if err != nil {
			return
		}
		p.send('R', be32(3)) // asks for the password in the clear, so that the log shows what was tried
		kind, body, err := p.read()
		if err != nil || kind != 'p' || !late.Stop() {
			return
		}
		user, name := params["user"], firstOf(params["database"], params["user"])
		password, _, _ := strings.Cut(string(body), "\x00")
		if !s.databaseLogin(from, params["application_name"], user, password) {
			time.Sleep(time.Second)
			p.fail("FATAL", &sqlError{"28P01", fmt.Sprintf("password authentication failed for user \"%s\"", clean(user, 63))})
			_ = p.w.Flush()
			return
		}
		if name != databaseName && name != "postgres" {
			p.fail("FATAL", &sqlError{"3D000", fmt.Sprintf("database \"%s\" does not exist", clean(name, 63))})
			_ = p.w.Flush()
			return
		}
		p.send('R', be32(0))
		for _, kv := range settings[:announced] {
			p.send('S', []byte(kv[0]+"\x00"+kv[1]+"\x00"))
		}
		p.send('K', append(be32(int(randomSeed()%30000)+1000), be32(int(randomSeed()>>33))...))
		if p.ready() != nil {
			return
		}
		p.serve(&database{srv: s, ip: from.IP, port: from.Port, now: time.Now().UTC()})
	})
}

func (s *Server) databaseLogin(from Event, client, user, password string) bool {
	ok := user == databaseUser && password == databaseBait
	e := Event{T: time.Now().UTC(), Type: "login", IP: from.IP, Port: from.Port, UA: clean(client, 300), Method: "PostgreSQL",
		Path: clean(user, 60), Body: clean(password, 100), Key: "refused"}
	if ok {
		e.Key, e.Grant = "accepted", "database"
	}
	s.note(e)
	return ok
}

// settings are what SHOW knows. A client is told the first of them when it signs in.
var settings = [][2]string{{"server_version", databaseVersion}, {"server_encoding", "UTF8"}, {"client_encoding", "UTF8"},
	{"DateStyle", "ISO, MDY"}, {"TimeZone", "Etc/UTC"}, {"integer_datetimes", "on"}, {"standard_conforming_strings", "on"},
	{"is_superuser", "off"}, {"session_authorization", databaseUser}, {"default_transaction_read_only", "on"}, {"in_hot_standby", "off"},
	{"transaction_read_only", "on"}, {"transaction_isolation", "read committed"}, {"default_transaction_isolation", "read committed"},
	{"statement_timeout", "3s"}, {"search_path", "\"$user\", public"}, {"ssl", "off"}, {"port", "5432"}}

const announced = 11

var placeholder = regexp.MustCompile(`\$([0-9]{1,3})`)

type pgConn struct {
	r      *bufio.Reader
	w      *bufio.Writer
	status byte // I idle, T in a transaction, E in a failed one
}

func be32(n int) []byte {
	if n < 0 || n > math.MaxInt32 {
		return []byte{0, 0, 0, 0} // nothing here is that long
	}
	return binary.BigEndian.AppendUint32(nil, uint32(n))
}

func be16(n int) []byte {
	if n < 0 || n > math.MaxInt16 {
		return []byte{0, 0} // nothing here has that many
	}
	return binary.BigEndian.AppendUint16(nil, uint16(n))
}

func (p *pgConn) send(kind byte, body []byte) {
	_ = p.w.WriteByte(kind)
	_, _ = p.w.Write(be32(len(body) + 4))
	_, _ = p.w.Write(body)
}

func (p *pgConn) ready() error {
	p.send('Z', []byte{p.status})
	return p.w.Flush()
}

func (p *pgConn) fail(severity string, e *sqlError) {
	if p.status == 'T' {
		p.status = 'E'
	}
	p.send('E', []byte("S"+severity+"\x00V"+severity+"\x00C"+e.code+"\x00M"+e.message+"\x00\x00"))
}

// block reads a length and what follows it.
func (p *pgConn) block() ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(p.r, head[:]); err != nil {
		return nil, err
	}
	n := int64(binary.BigEndian.Uint32(head[:]))
	if n < 4 || n > maxMessage {
		return nil, errors.New("bad length")
	}
	b := make([]byte, n-4)
	_, err := io.ReadFull(p.r, b)
	return b, err
}

func (p *pgConn) read() (byte, []byte, error) {
	if err := p.w.Flush(); err != nil {
		return 0, nil, err
	}
	kind, err := p.r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	b, err := p.block()
	return kind, b, err
}

func (p *pgConn) startup() (map[string]string, error) {
	for range 3 {
		b, err := p.block()
		if err != nil || len(b) < 4 {
			return nil, errors.New("not a client")
		}
		code := binary.BigEndian.Uint32(b)
		if code == 80877103 || code == 80877104 { // asks for TLS or GSS
			_ = p.w.WriteByte('N')
			if err := p.w.Flush(); err != nil {
				return nil, err
			}
			continue
		}
		if code>>16 != 3 {
			return nil, errors.New("not a client")
		}
		if code&0xffff != 0 {
			p.send('v', append(be32(0), be32(0)...)) // offers protocol 3.0 instead
		}
		params := map[string]string{}
		f := strings.Split(string(b[4:]), "\x00")
		for i := 0; i+1 < len(f) && f[i] != ""; i += 2 {
			params[f[i]] = f[i+1]
		}
		return params, nil
	}
	return nil, errors.New("not a client")
}

func (p *pgConn) columns(r *result) {
	if r.cols == nil {
		p.send('n', nil)
		return
	}
	b := be16(len(r.cols))
	for _, c := range r.cols {
		b = append(b, c+"\x00"...)
		b = append(b, 0, 0, 0, 0, 0, 0) // from no table
		b = append(b, be32(25)...)      // everything is text, which looks the same in both formats
		b = append(b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0)
	}
	p.send('T', b)
}

func (p *pgConn) rows(r *result) {
	for _, row := range r.rows {
		b := be16(len(row))
		for _, v := range row {
			b = append(append(b, be32(len(v))...), v...)
		}
		p.send('D', b)
	}
	p.send('C', []byte(r.tag+"\x00"))
}

// do answers one statement and keeps track of the transaction it is in.
func (p *pgConn) do(db *database, q string, log bool) (*result, *sqlError) {
	r, e := p.answer(db, q, log)
	if log {
		db.srv.answered("PostgreSQL", db.ip, r.text(e))
	}
	return r, e
}

// text is the answer as a client would show it, for the log.
func (r *result) text(e *sqlError) string {
	if e != nil {
		return "ERROR: " + e.message
	}
	lines := []string{}
	if r.cols != nil {
		lines = append(lines, strings.Join(r.cols, " | "))
	}
	for _, row := range r.rows[:min(len(r.rows), 20)] {
		lines = append(lines, strings.Join(row, " | "))
	}
	return strings.Join(append(lines, r.tag), "\n")
}

func (p *pgConn) answer(db *database, q string, log bool) (*result, *sqlError) {
	if log {
		db.srv.note(Event{T: time.Now().UTC(), Type: "query", IP: db.ip, Port: db.port, Method: "PostgreSQL", Path: databaseUser, Body: clean(q, 2000)})
	}
	first, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(q))+" ", " ")
	switch first {
	case "commit", "end", "rollback", "abort":
		tag := "COMMIT"
		if p.status == 'E' || first == "rollback" || first == "abort" {
			tag = "ROLLBACK"
		}
		if log {
			p.status = 'I'
		}
		return &result{tag: tag}, nil
	}
	if p.status == 'E' {
		return nil, &sqlError{"25P02", "current transaction is aborted, commands ignored until end of transaction block"}
	}
	switch first {
	case "begin", "start":
		if log {
			p.status = 'T'
		}
		return &result{tag: "BEGIN"}, nil
	}
	r, e := (*result)(nil), errTimeout
	if start := time.Now(); !db.late() {
		r, e = db.query(q)
		db.srv.worked(db.ip, time.Since(start))
	}
	if e == errTimeout && log {
		time.Sleep(queryTime)
	}
	return r, e
}

// pgSession is a connection after the login.
type pgSession struct {
	*pgConn
	db                  *database
	statements, portals map[string]string
}

func (p *pgConn) serve(db *database) {
	s := &pgSession{p, db, map[string]string{}, map[string]string{}}
	skip := false // after an error, everything up to the next sync is ignored
	for {
		kind, body, err := p.read()
		if err != nil || kind == 'X' {
			return
		}
		if skip && kind != 'S' {
			continue
		}
		time.Sleep(20 * time.Millisecond)
		if !db.srv.limiter.allow(ipKey(db.ip), time.Now()) {
			time.Sleep(2 * time.Second)
		}
		db.until = time.Now().Add(min(maxQuery, db.srv.workLeft(db.ip)))
		f := &fields{b: body}
		var e *sqlError
		switch kind {
		case 'Q':
			s.simple(f)
			if p.ready() != nil {
				return
			}
		case 'P':
			s.parse(f)
		case 'B':
			s.bind(f)
		case 'D':
			e = s.describe(f)
		case 'E':
			e = s.execute(f)
		case 'C':
			p.send('3', nil)
		case 'S':
			skip = false
			if p.ready() != nil {
				return
			}
		case 'H':
		default:
			p.fail("FATAL", &sqlError{"08P01", fmt.Sprintf("invalid frontend message type %d", kind)})
			_ = p.w.Flush()
			return
		}
		if e != nil {
			p.fail("ERROR", e)
			skip = true
		}
	}
}

// simple answers a message with whole statements in it, up to the first that fails.
func (s *pgSession) simple(f *fields) {
	list := statementsOf(f.text())
	if len(list) > maxStatements {
		list = list[:maxStatements]
	}
	if len(list) == 0 {
		s.send('I', nil)
	}
	for _, q := range list {
		r, e := s.do(s.db, q, true)
		if e != nil {
			s.fail("ERROR", e)
			return
		}
		if r.cols != nil {
			s.columns(r)
		}
		s.rows(r)
	}
}

func (s *pgSession) parse(f *fields) {
	name, q := f.text(), f.text()
	if len(s.statements) >= 50 {
		clear(s.statements)
	}
	s.statements[name] = strings.TrimRight(strings.TrimSpace(q), "; \n")
	s.send('1', nil)
}

func (s *pgSession) bind(f *fields) {
	portal, name := f.text(), f.text()
	if len(s.portals) >= 50 {
		clear(s.portals)
	}
	s.portals[portal] = f.bind(s.statements[name])
	s.send('2', nil)
}

func (s *pgSession) describe(f *fields) *sqlError {
	of, name := f.byte(), f.text()
	q := s.portals[name]
	if of == 'S' {
		q = s.statements[name]
		n := 0
		for _, m := range placeholder.FindAllStringSubmatch(q, -1) {
			k, _ := strconv.Atoi(m[1])
			n = max(n, k)
		}
		b := be16(n)
		for range n {
			b = append(b, be32(25)...)
		}
		s.send('t', b)
	}
	r, e := s.do(s.db, q, false)
	if e != nil { // the client does not get to execute it, so this is the time to log it
		_, e = s.do(s.db, q, true)
		return e
	}
	s.columns(r)
	return nil
}

func (s *pgSession) execute(f *fields) *sqlError {
	q := s.portals[f.text()]
	if q == "" {
		s.send('I', nil)
		return nil
	}
	r, e := s.do(s.db, q, true)
	if e == nil {
		s.rows(r)
	}
	return e
}

// fields reads the parts of a message. Whatever is missing reads as zero.
type fields struct{ b []byte }

func (f *fields) take(n int) []byte {
	if n < 0 || n > len(f.b) {
		f.b = nil
		return make([]byte, min(max(n, 0), 8))
	}
	v := f.b[:n]
	f.b = f.b[n:]
	return v
}

func (f *fields) byte() byte { return f.take(1)[0] }
func (f *fields) int16() int { return int(binary.BigEndian.Uint16(f.take(2))) }

func (f *fields) text() string {
	s, rest, _ := bytes.Cut(f.b, []byte{0})
	f.b = rest
	return string(s) // a copy, so that a short name does not keep the whole message
}

// bind puts the parameters of a prepared statement into its text. A connection keeps many
// of these, so none gets longer than a statement that is sent whole.
func (f *fields) bind(q string) string {
	formats := make([]int, f.int16()%1000)
	for i := range formats {
		formats[i] = f.int16()
	}
	n := f.int16() % 1000
	values := make([]string, n)
	for i := range values {
		size := binary.BigEndian.Uint32(f.take(4))
		if size > math.MaxInt32 { // below zero, for a client
			values[i] = "null"
			continue
		}
		v := f.take(int(size))
		format := 0
		if len(formats) == 1 {
			format = formats[0]
		} else if i < len(formats) {
			format = formats[i]
		}
		if format == 1 && (len(v) == 2 || len(v) == 4 || len(v) == 8) && slices.ContainsFunc(v, func(x byte) bool { return x < ' ' }) {
			// A number in binary. Text of the same length has no control characters.
			var number uint64
			for _, x := range v {
				number = number<<8 | uint64(x)
			}
			values[i] = strconv.FormatUint(number, 10)
			continue
		}
		values[i] = "'" + strings.ReplaceAll(string(v), "'", "''") + "'"
	}
	b := &strings.Builder{}
	for i := 0; i < len(q); i++ {
		j := i + 1
		for q[i] == '$' && j < len(q) && q[j] >= '0' && q[j] <= '9' {
			j++
		}
		if k, err := strconv.Atoi(q[i+1 : j]); q[i] == '$' && err == nil && k >= 1 && k <= n && b.Len() < maxMessage {
			b.WriteString(values[k-1])
			i = j - 1
			continue
		}
		b.WriteByte(q[i])
	}
	return strings.Clone(b.String()[:min(b.Len(), maxMessage)])
}
