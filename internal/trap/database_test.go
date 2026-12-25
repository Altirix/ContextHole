package trap

import (
	"encoding/binary"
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
	defer st.Close()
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
			if code != 200 || strings.Contains(body, databasePassword) != on {
				t.Errorf("%v %s: %d %s", on, path, code, body)
			}
			if path != "/.env" && !strings.Contains(body, `"Config"`) {
				t.Error(body)
			}
		}
	}
}

// TestDatabaseProtocol signs in and runs a prepared statement with a binary number.
func TestDatabaseProtocol(t *testing.T) {
	r := newRig(t, 1<<22)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go r.srv.ServeDatabase(l)
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	send := func(kind string, body string) { c.Write(append(append([]byte(kind), be32(len(body)+4)...), body...)) }
	until := func(end byte) (all string) {
		t.Helper()
		for {
			var h [5]byte
			if _, err := io.ReadFull(c, h[:]); err != nil {
				t.Fatalf("%v after %q", err, all)
			}
			b := make([]byte, binary.BigEndian.Uint32(h[1:])-4)
			io.ReadFull(c, b)
			all += string(h[:1]) + string(b)
			if h[0] == end {
				return all
			}
		}
	}
	send("", "\x04\xd2\x16\x2f")
	var no [1]byte
	if io.ReadFull(c, no[:]); no[0] != 'N' {
		t.Fatalf("TLS: %q", no)
	}
	send("", "\x00\x03\x00\x00user\x00"+databaseUser+"\x00database\x00platform\x00\x00")
	until('R')
	send("p", databasePassword+"\x00")
	until('Z')
	send("P", "\x00select id from customers where id = $1\x00\x00\x00")
	send("D", "S\x00")
	send("B", "\x00\x00\x00\x01\x00\x01\x00\x01\x00\x00\x00\x02\x03\xed\x00\x00")
	send("E", "\x00\x00\x00\x00\x00")
	send("S", "")
	if got := until('Z'); !strings.Contains(got, "1005") || !strings.Contains(got, "SELECT 1") {
		t.Fatalf("%q", got)
	}
	if !strings.Contains(strings.Join(r.alerts, "\n"), "signed in to the fake database") {
		t.Errorf("alerts: %v", r.alerts)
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
	f.Cleanup(func() { st.Close() })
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
