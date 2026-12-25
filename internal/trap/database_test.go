package trap

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func newDatabase(r *rig) *database {
	return &database{srv: r.srv, ip: "192.0.2.1", now: time.Now().UTC(), until: time.Now().Add(time.Minute)}
}

func TestDatabaseAnswers(t *testing.T) {
	r := newRig(t, 1<<22)
	db := newDatabase(r)
	for q, want := range map[string]string{
		"select current_user": "app_readonly", "SELECT 1 AS x": "1", "select count(*) from customers;": "412",
		"select name from public.service_accounts where secret_ref like 'escrow:%' order by name desc limit 1": "git-deploy",
		"select c.id from customers c where c.id in (1003, '1004') and not id = 1003":                          "1004",
		"select c.id from customers c where c.id in (1003, '1004') and id <> 1003":                             "1004",
		"select id from customers where id < 1002 or id = 1412":                                                "1001 1412",
		"select tablename from pg_tables where tablename = 'deploys'":                                          "deploys",
		"select passwd from pg_shadow":                                                                         "ERROR",
		"delete from customers":                                                                                "ERROR",
		"copy x to program 'id'":                                                                               "ERROR",
		"select pg_read_file('/etc/x')":                                                                        "ERROR",
		"select nope from customers":                                                                           "ERROR",
		"select * from customers, deploys":                                                                     "ERROR",
		"select /* x */ 'a;b' -- y":                                                                            "a;b",
	} {
		got := "ERROR"
		if res, err := db.query(strings.TrimSuffix(q, ";")); err == nil {
			cells := []string{}
			for _, row := range res.rows {
				cells = append(cells, row...)
			}
			got = strings.Join(cells, " ")
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", q, got, want)
		}
	}
	if l := statementsOf("select 'a;b'; select 2 ;; -- c"); len(l) != 2 {
		t.Errorf("%q", l)
	}
	for _, tab := range db.tables() {
		for _, row := range tab.rows() {
			if len(row) != len(tab.cols) {
				t.Fatalf("%s has %d columns and a row of %d", tab.name, len(tab.cols), len(row))
			}
		}
	}
}

func TestHandedOverClaim(t *testing.T) {
	r := newRig(t, 1<<22)
	db := newDatabase(r)
	read := func() []string {
		res, err := db.query("select claim, part_key from escrow_claims")
		if err != nil || len(res.rows) != 1 {
			t.Fatalf("%v %v", res, err)
		}
		return res.rows[0]
	}
	first := read()
	if again := read(); again[0] != first[0] || len(r.store.claims) != 1 {
		t.Fatal("every look makes a new claim")
	}
	c := r.store.claims[first[0]]
	if v := r.store.visitors[c.Visitor]; !v.Entered.IsZero() {
		t.Error("reading a table counts as playing")
	}
	if code, _, body := r.do("POST", "/recovery/claims/"+c.ID+"/unseal", `{"key":"`+first[1]+`"}`, "192.0.2.1"); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if v := r.store.visitors[c.Visitor]; v.Entered.IsZero() {
		t.Error("using the claim does not count as playing")
	}
	st, err := Open(r.dir, 1<<22, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer shut(st)
	if st.claims[c.ID].maskedKey() != c.maskedKey() {
		t.Error("the key differs after a restart")
	}
}

func TestDatabaseLoginIsOnlyOfferedWhenItWorks(t *testing.T) {
	r := newRig(t, 1<<22)
	for _, on := range []bool{false, true} {
		r.srv.Database = on
		for _, path := range []string{"/.env", "/containers/abc/json"} {
			code, _, body := r.do("GET", path, "", "192.0.2.1")
			if code != 200 || strings.Contains(body, databaseBait) != on {
				t.Errorf("%v %s: %d %s", on, path, code, body)
			}
			if path != "/.env" && !strings.Contains(body, `"Config"`) {
				t.Error(body)
			}
		}
	}
}

// pgClient is signed in to the fake database.
type pgClient struct {
	t testing.TB
	net.Conn
}

func (c *pgClient) send(kind, body string) {
	c.t.Helper()
	_, err := c.Write(append(append([]byte(kind), be32(len(body)+4)...), body...))
	must(c.t, err)
}

func (c *pgClient) until(end byte) (all string) {
	c.t.Helper()
	for {
		var h [5]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			c.t.Fatalf("%v after %.300q", err, all)
		}
		b := make([]byte, binary.BigEndian.Uint32(h[1:])-4)
		_, err := io.ReadFull(c, b)
		must(c.t, err)
		all += string(h[:1]) + string(b)
		if h[0] == end {
			return all
		}
	}
}

// databaseClients starts the fake database and returns a function that signs in to it.
func databaseClients(t testing.TB, r *rig) func() *pgClient {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shut(l) })
	go func() { _ = r.srv.ServeDatabase(l) }()
	return func() *pgClient {
		conn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { shut(conn) })
		must(t, conn.SetDeadline(time.Now().Add(60*time.Second)))
		c := &pgClient{t, conn}
		c.send("", "\x04\xd2\x16\x2f")
		var no [1]byte
		if _, err := io.ReadFull(c, no[:]); err != nil || no[0] != 'N' {
			t.Fatalf("TLS: %q", no)
		}
		c.send("", "\x00\x03\x00\x00user\x00"+databaseUser+"\x00database\x00platform\x00\x00")
		c.until('R')
		c.send("p", databaseBait+"\x00")
		c.until('Z')
		return c
	}
}

// TestDatabaseProtocol signs in and runs a prepared statement with a binary number.
func TestDatabaseProtocol(t *testing.T) {
	r := newRig(t, 1<<22)
	c := databaseClients(t, r)()
	c.send("P", "\x00select id from customers where id = $1\x00\x00\x00")
	c.send("D", "S\x00")
	c.send("B", "\x00\x00\x00\x01\x00\x01\x00\x01\x00\x00\x00\x02\x03\xed\x00\x00")
	c.send("E", "\x00\x00\x00\x00\x00")
	c.send("S", "")
	if got := c.until('Z'); !strings.Contains(got, "1005") || !strings.Contains(got, "SELECT 1") {
		t.Fatalf("%q", got)
	}
	if !strings.Contains(strings.Join(r.alerts, "\n"), "signed in to the fake database") {
		t.Errorf("alerts: %v", r.alerts)
	}
}

func TestHandedOverClaimHasAnAddress(t *testing.T) {
	for base, want := range map[string]string{"": "http://escrow.internal/recovery/claims/", "http://tools.example.net/": "http://tools.example.net/recovery/claims/"} {
		r := newRig(t, 1<<22)
		r.srv.PublicURL = base
		res, err := newDatabase(r).query("select note from escrow_claims")
		if err != nil {
			t.Fatal(err.message)
		}
		if note := res.rows[0][0]; !strings.Contains(note, "here: "+want) {
			t.Errorf("with the address %q: %q", base, note)
		}
	}
}

// Client libraries ask for these when they connect.
func TestDatabaseShowsItsSettings(t *testing.T) {
	db := newDatabase(newRig(t, 1<<22))
	for q, want := range map[string]string{
		"show standard_conforming_strings":    "[standard_conforming_strings] [[on]]",
		"show client_encoding":                "[client_encoding] [[UTF8]]",
		"show datestyle":                      "[DateStyle] [[ISO, MDY]]",
		"show time zone":                      "[TimeZone] [[Etc/UTC]]",
		"show transaction isolation level":    "[transaction_isolation] [[read committed]]",
		"select current_setting('port') as p": "[p] [[5432]]",
	} {
		res, err := db.query(q)
		if err != nil {
			t.Errorf("%s: %s", q, err.message)
		} else if got := fmt.Sprint(res.cols, " ", res.rows); got != want {
			t.Errorf("%s: %s, want %s", q, got, want)
		}
	}
	if res, err := db.query("show all"); err != nil || len(res.rows) != len(settings) {
		t.Errorf("show all: %v %v", res, err)
	}
	if _, err := db.query("show nonsense"); err == nil || err.code != "42704" {
		t.Errorf("show nonsense: %v", err)
	}
	if settings[announced-1][0] != "in_hot_standby" {
		t.Errorf("a client is told of the settings up to %s", settings[announced-1][0])
	}
}

// Bound statements are kept with their parameters written out, 50 for each connection.
func TestBoundStatementsStaySmall(t *testing.T) {
	r := newRig(t, 1<<22)
	dial := databaseClients(t, r)
	before := heap()
	const conns = 4
	var all []*pgClient
	for range conns {
		c := dial()
		all = append(all, c)
		c.send("P", "s\x00"+strings.Repeat("$1", 8000)+"\x00\x00\x00")
		value := strings.Repeat("x", 15000)
		for i := range 50 {
			c.send("B", fmt.Sprintf("p%d\x00s\x00\x00\x00\x00\x01", i)+string(be32(len(value)))+value+"\x00\x00")
		}
		c.send("S", "")
	}
	for _, c := range all {
		c.until('Z')
	}
	each := int64(heap()-before) / conns
	if each*maxConnsPerAddr > 400<<20 {
		t.Errorf("%d KB for each connection, and one address may have %d of them", each>>10, maxConnsPerAddr)
	}
}

func FuzzDatabase(f *testing.F) {
	for _, q := range []string{"select * from customers where id > 5 or id in (1,2) order by 1 desc limit 3 offset 2", "select version(), count(*)", "\"", "select $1", "table deploys", "show x", "select pg_catalog.version("} {
		f.Add(q, []byte("\x00\x01\x00\x01\x00\x01\x00\x00\x00\x02\x03\xed"))
	}
	st, err := Open(f.TempDir(), 1<<20, nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { shut(st) })
	db := &database{srv: &Server{Store: st}, ip: "192.0.2.1", now: time.Now(), until: time.Now().Add(time.Hour)}
	f.Add("select id,id from customers where company ~ '(.?){30}x' order by 4,6", []byte{})
	f.Fuzz(func(t *testing.T, q string, b []byte) {
		defer cheap(t)()
		q = (&fields{b: b}).bind(q)
		for _, one := range statementsOf(q) {
			r, e := db.query(one)
			if (r == nil) == (e == nil) {
				t.Fatalf("%q: %v %v", one, r, e)
			}
			if r != nil {
				for _, row := range r.rows {
					if len(row) != len(r.cols) {
						t.Fatalf("%q: %d columns, row of %d", one, len(r.cols), len(row))
					}
				}
			}
		}
	})
}

// A visitor that comes back must find the rows it has seen as they were.
func TestMadeUpRowsKeepTheirDates(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	later := map[string]bool{}
	for _, x := range (&database{srv: &Server{Shell: true}, now: now.AddDate(0, 0, 40)}).tables() {
		if x.name != "escrow_claims" {
			for _, row := range x.rows() {
				later[x.name+strings.Join(row, "|")] = true
			}
		}
	}
	for _, x := range (&database{srv: &Server{Shell: true}, now: now}).tables() {
		if x.name == "escrow_claims" {
			continue
		}
		rows, lost := x.rows(), 0
		for _, row := range rows {
			if !later[x.name+strings.Join(row, "|")] {
				lost++
			}
		}
		if want := map[string]int{"audit_log": 160}[x.name]; lost != want { // it keeps 45 days
			t.Errorf("%s: %d of %d rows were not there 40 days later, want %d", x.name, lost, len(rows), want)
		}
	}
}

func TestAuditLogIsInOrder(t *testing.T) {
	for _, x := range (&database{srv: &Server{}, now: start.Add(time.Minute)}).tables() {
		if x.name != "audit_log" {
			continue
		}
		rows := x.rows()
		for i, row := range rows[1:] {
			if row[1] <= rows[i][1] || row[1] >= start.Format(time.DateOnly) {
				t.Errorf("%q comes after %q", row, rows[i])
			}
		}
	}
}

// What libpq's PQexecParams, psycopg 3, pgx and JDBC send: parse, bind, describe, execute, sync.
func TestFailedPreparedStatementsAreLogged(t *testing.T) {
	r := newRig(t, 1<<22)
	c := databaseClients(t, r)()
	for _, q := range []string{"select 1", "drop table customers", "select pg_read_file('/etc/passwd')", "copy x from program 'id'"} {
		c.send("P", "\x00"+q+"\x00\x00\x00")
		c.send("B", "\x00\x00\x00\x00\x00\x00\x00\x00")
		c.send("D", "P\x00")
		c.send("E", "\x00\x00\x00\x00\x00")
		c.send("S", "")
		c.until('Z')
		logged := false
		for _, e := range r.locked() {
			logged = logged || e.Type == "query" && e.Body == q
		}
		if !logged {
			t.Errorf("%q was answered and is not in the log", q)
		}
	}
}

// Correct queries may get the right answer or the timeout, but no wrong answer and no error
// that says the query is wrong. See the comment of errTimeout.
func TestCorrectQueries(t *testing.T) {
	db := newDatabase(newRig(t, 1<<22))
	for q, rows := range map[string]int{
		"select distinct plan from customers":                  4,
		"select id from customers limit all":                   412,
		"select distinct plan from customers limit 3 offset 2": 2,
		"select count(*) from customers limit 0":               0,
		"select count(*) from customers offset 1 row":          0,
		"select company as c from customers order by c":        412,
		"select id from customers order by random() limit 1":   1,
		"select id from customers where lower(country) = 'de'": -1,
		"select id from customers where length(company) > 3":   412,
	} {
		res, err := db.query(q)
		switch {
		case err != nil && err != errTimeout:
			t.Errorf("%q: %s %s", q, err.code, err.message)
		case err == nil && rows >= 0 && len(res.rows) != rows:
			t.Errorf("%q: %d rows, want %d", q, len(res.rows), rows)
		}
	}
}
