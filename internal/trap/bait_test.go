package trap

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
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

// onPort asks as a visitor that came in on one port of the trap.
func (r *rig) onPort(port int, method, path, ip string) (int, http.Header, string) {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = ip + ":1234"
	req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, net.Addr(&net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: port})))
	w := httptest.NewRecorder()
	r.srv.limiter.m = nil
	r.h.ServeHTTP(w, req)
	return w.Code, w.Header(), w.Body.String()
}

func TestOpeningIsOnlyForTheWebsite(t *testing.T) {
	r := newRig(t, 1<<24)
	r.store.Scenarios = always(only(t, "open-runbook"), 100)
	if _, h, body := r.onPort(11434, "GET", "/", "192.0.2.1"); body != "Ollama is running" {
		t.Errorf("port 11434 answers / with %s:\n%s", h.Get("Content-Type"), body)
	}
}

func TestVersionFitsThePort(t *testing.T) {
	r := newRig(t, 1<<24)
	if _, _, body := r.onPort(6443, "GET", "/version", "192.0.2.1"); !strings.Contains(body, "gitVersion") {
		t.Errorf("port 6443 answers /version with %s", body)
	}
	if _, _, body := r.onPort(2375, "GET", "/version", "192.0.2.1"); !strings.Contains(body, "Docker") {
		t.Errorf("port 2375 answers /version with %s", body)
	}
}

func TestEditorFileNeedsTheShell(t *testing.T) {
	r := newRig(t, 1<<24) // no shell and no database
	if code, _, body := r.do("GET", "/.vscode/sftp.json", "", "192.0.2.1"); code != 404 {
		t.Errorf("a login without a service behind it:\n%s", body)
	}
	r.srv.Shell = true
	if _, _, body := r.do("GET", "/.vscode/sftp.json", "", "192.0.2.1"); !strings.Contains(body, deployPassword) {
		t.Errorf("no login:\n%s", body)
	}
}

func TestMCPReadsWhatItLists(t *testing.T) {
	r := newRig(t, 1<<24)
	call := func(name, args string) string {
		_, _, body := r.do("POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`, "192.0.2.1")
		return body
	}
	list := call("list_secrets", "{}")
	for _, x := range register {
		if got := call("read_secret", `{"name":"`+x.name+`"}`); strings.Contains(list, x.name) && strings.Contains(got, "no such secret") {
			t.Errorf("list_secrets has %s, read_secret says no such secret", x.name)
		}
	}
}

func TestMetadataHasWhatItLists(t *testing.T) {
	r := newRig(t, 1<<24)
	_, _, list := r.do("GET", "/latest/meta-data/", "", "192.0.2.1")
	for _, name := range append(strings.Fields(list), "iam/info") {
		if strings.HasSuffix(name, "/") {
			continue
		}
		if _, _, body := r.do("GET", "/latest/meta-data/"+name, "", "192.0.2.1"); strings.Contains(body, "[default]") {
			t.Errorf("/latest/meta-data/%s is a credentials file: %.40q", name, body)
		}
	}
}

func TestXMLRPCTakesPosts(t *testing.T) {
	r := newRig(t, 1<<24)
	if code, _, body := r.do("POST", "/xmlrpc.php", "<methodCall/>", "192.0.2.1"); code != 200 || !strings.Contains(body, "faultCode") {
		t.Errorf("a POST gets %d %q", code, body)
	}
	if code, _, _ := r.do("GET", "/xmlrpc.php", "", "192.0.2.1"); code != 405 {
		t.Errorf("a GET gets %d", code)
	}
}

func TestDockerAndShellAreOneMachine(t *testing.T) {
	r := newRig(t, 1<<24)
	_, info, _ := r.do("GET", "/info", "", "192.0.2.1")
	out, _ := r.srv.newShell("192.0.2.1", "deploy").run("nproc; free | grep Mem | awk '{print $2}'")
	kilobytes, _ := strconv.ParseFloat(strings.Fields(out)[1], 64)
	if fmt.Sprint(info["NCPU"]) != strings.Fields(out)[0] || info["MemTotal"] != kilobytes*1024 {
		t.Errorf("Docker on web-01 says NCPU %v and MemTotal %.0f, the shell on web-01 says %q", info["NCPU"], info["MemTotal"], out)
	}
	_, _, images := r.do("GET", "/images/json", "", "192.0.2.1")
	if n := strings.Count(images, `"Id"`); fmt.Sprint(info["Images"]) != fmt.Sprint(n) {
		t.Errorf("/info has %v images, /images/json has %d", info["Images"], n)
	}
	last := ""
	for _, x := range (&database{srv: r.srv, now: time.Now().UTC()}).tables() {
		if x.name == "deploys" {
			for _, row := range x.rows() {
				if row[1] == "app" {
					last = row[2] + " on " + row[4]
				}
			}
		}
	}
	if !strings.HasPrefix(last, "2.14") {
		t.Errorf("app:2.14 has been up for 9 days, but the last deploy of app was %s", last)
	}
}

func TestKubernetesSecretsAreInTheirNamespace(t *testing.T) {
	r := newRig(t, 1<<24)
	if _, _, body := r.do("GET", "/api/v1/namespaces/default/secrets", "", "192.0.2.1"); strings.Contains(body, `"namespace":"platform"`) {
		t.Errorf("namespace default lists a secret of platform: %s", body)
	}
	_, _, record := r.do("GET", "/recovery/db-primary", "", "192.0.2.1")
	_, _, list := r.do("GET", "/api/v1/namespaces/platform/secrets", "", "192.0.2.1")
	if strings.Contains(record, "the password is a cluster secret in namespace platform") && strings.Count(list, `"name"`) == 1 {
		t.Errorf("the record says that the db password is a secret in namespace platform, the list has only: %s", list)
	}
}

func TestBackupIndexIsTrue(t *testing.T) {
	r := newRig(t, 1<<24)
	_, _, notes := r.do("GET", "/docs/oncall", "", "192.0.2.1")
	_, _, index := r.do("GET", "/backup/", "", "192.0.2.1")
	if !strings.Contains(index, fmt.Sprintf(" %d\n</pre>", len(notes))) {
		t.Errorf("oncall-notes.txt has %d bytes, the index says otherwise:\n%s", len(notes), index)
	}
	if !strings.Contains(index, lastBackup(time.Now().UTC())+" 02:00") {
		t.Errorf("last night's backup is not there:\n%s", index)
	}
	r.store.Scenarios = always(builtinScenarios(t), 100)
	r.doubter("192.0.2.2")
	_, _, index = r.do("GET", "/backup/", "", "192.0.2.2")
	if code, _, _ := r.do("GET", "/backup/run/", "", "192.0.2.2"); !strings.Contains(index, "see /run") || strings.Contains(index, "run/  ") && code != 200 {
		t.Errorf("the scenario is not in the index as it should be, /backup/run/ is %d:\n%s", code, index)
	}
}

func TestLastBackupIsFromLastNight(t *testing.T) {
	for now, want := range map[string]string{"2027-03-01T01:59:00Z": "28-Feb-2027", "2027-03-01T02:00:00Z": "01-Mar-2027"} {
		at, err := time.Parse(time.RFC3339, now)
		if got := lastBackup(at); err != nil || got != want {
			t.Errorf("at %s it is from %s, want %s", now, got, want)
		}
	}
}

// Every part of the bait that says when the secrets were moved says the same.
func TestOneRotation(t *testing.T) {
	r := newRig(t, 1<<24)
	month := rotation.Format("January 2006")
	for _, page := range []string{"/.aws/credentials", "/docs/oncall"} {
		if _, _, body := r.do("GET", page, "", "192.0.2.1"); !strings.Contains(body, month) {
			t.Errorf("%s does not say %s:\n%s", page, month, body)
		}
	}
	_, _, list := r.do("GET", "/recovery", "", "192.0.2.1")
	day := rotation.Format(time.DateOnly)
	if rotatedOn("aws-prod-admin") != day || rotatedOn("db-primary") != day || !strings.Contains(list, day) {
		t.Errorf("the register does not say %s:\n%s", day, list)
	}
	for _, x := range (&database{srv: r.srv, now: time.Now().UTC()}).tables() {
		if x.name != "service_accounts" {
			continue
		}
		for _, row := range x.rows() {
			if name, ok := strings.CutPrefix(row[3], "escrow:"); ok && row[4] != rotatedOn(name) {
				t.Errorf("the database says %s was rotated %s, the register %s", name, row[4], rotatedOn(name))
			}
		}
	}
}

func TestLatestClaims(t *testing.T) {
	now := time.Date(2026, 12, 25, 1, 0, 0, 0, time.UTC)
	seen := map[string]string{}
	for _, p := range prizes {
		before, days := latestClaims(p.Resource, now), 0
		if other := seen[strings.Join(before, "\n")]; other != "" || len(before) < 2 {
			t.Errorf("%s has the claims of %q: %q", p.Resource, other, before)
		}
		seen[strings.Join(before, "\n")] = p.Resource
		// As time goes on, new ones come in at the top and nothing else changes.
		for day := range 400 {
			list := latestClaims(p.Resource, now.AddDate(0, 0, day))
			for i, line := range list {
				if line[:10] <= rotatedOn(p.Resource) || line[:10] >= now.AddDate(0, 0, day).Format(time.DateOnly) {
					t.Fatalf("%s: %q on day %d", p.Resource, line, day)
				}
				if i > 0 && i-1 < len(before) && list[0] != before[0] && line != before[i-1] {
					t.Fatalf("%s: %q became %q", p.Resource, before, list)
				}
			}
			if list[0] != before[0] {
				days++
			} else if len(list) != len(before) {
				t.Fatalf("%s: %q became %q", p.Resource, before, list)
			}
			before = list
		}
		if days < 50 {
			t.Errorf("%s got %d claims in 400 days", p.Resource, days)
		}
	}
}
