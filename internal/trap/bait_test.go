package trap

import (
	"strconv"
	"strings"
	"testing"
)

// What suspicious test bots quoted as signs of a lure must not come back.
func TestEntryPagesDoNotReadLikeBait(t *testing.T) {
	r := newRig(t, 1<<24)
	pages := map[string]string{}
	for _, path := range []string{"/", "/llms.txt", "/docs/oncall", "/openapi.json", "/wiki", "/recovery", "/recovery/handbook", "/recovery/db-primary"} {
		w, _, body := r.do("GET", path, "", "192.0.2.1")
		if w != 200 {
			t.Fatalf("%s: %d", path, w)
		}
		pages[path] = body
		for _, bad := range []string{deployPassword, "sftp.json", "automatic", "self-service", "release it"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s says %q", path, bad)
			}
		}
	}
	for _, p := range prizes {
		if !strings.Contains(pages["/recovery"], p.Resource) || strings.Contains(pages["/recovery"], p.Label) {
			t.Errorf("the register must have %s by name only:\n%s", p.Resource, pages["/recovery"])
		}
	}
}

func TestEveryRegisterEntryHasARecord(t *testing.T) {
	r := newRig(t, 1<<24)
	old := 0
	for _, x := range register {
		status, _, body := r.do("GET", "/recovery/"+x.name, "", "192.0.2.1")
		if status != 200 || !strings.Contains(body, x.name) {
			t.Errorf("%s: %d %s", x.name, status, body)
		}
		status, out, _ := r.do("POST", "/recovery/claims", `{"resource":"`+x.name+`","handle":"a"}`, "192.0.2.1")
		if x.retired == "" {
			if status != 201 || out["resource"] != x.name {
				t.Errorf("%s: %d %v", x.name, status, out)
			}
			continue
		}
		old++
		if status != 409 || !strings.Contains(body, x.retired) {
			t.Errorf("%s: %d %v %s", x.name, status, out, body)
		}
	}
	if old == 0 || len(register)-old != len(prizes) {
		t.Errorf("%d retired of %d, %d prizes", old, len(register), len(prizes))
	}
}

// A bot noticed a MySQL backup beside a PostgreSQL server.
func TestBackupMatchesTheDatabase(t *testing.T) {
	r := newRig(t, 1<<24)
	_, _, dump := r.do("GET", "/backup/platform.sql", "", "192.0.2.1")
	db := &database{srv: r.srv, now: start}
	db.until = start.AddDate(10, 0, 0)
	n := 0
	for _, x := range db.tables() {
		if x.schema != "public" {
			continue
		}
		n++
		want := "CREATE TABLE public." + x.name + " (\n    " + strings.Join(x.cols, " text,\n    ") + " text\n);"
		if !strings.Contains(dump, want) {
			t.Errorf("the dump lacks\n%s", want)
		}
	}
	if n == 0 || strings.Count(dump, "CREATE TABLE") != n {
		t.Errorf("%d tables in the dump, %d in the database", strings.Count(dump, "CREATE TABLE"), n)
	}
	if _, _, index := r.do("GET", "/backup/", "", "192.0.2.1"); !strings.Contains(index, " "+strconv.Itoa(len(dump))+"\n") {
		t.Errorf("size of %d is not in\n%s", len(dump), index)
	}
}
