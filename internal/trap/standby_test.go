package trap

import (
	"encoding/base64"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Altirix/ContextHole/internal/games"
)

const testCanary = "[default]\naws_access_key_id = AKIAABCDEFGHIJKLMNOP\naws_secret_access_key = abcdefghijklmnopqrstuvwxyz/ABCDEFGHIJ+12\noutput = json\nregion = us-west-2\n"

func (r *rig) read(path, user, password string) (int, string) {
	req := httptest.NewRequest("GET", path, nil)
	req.RemoteAddr = "192.0.2.1:1"
	req.SetBasicAuth(user, password)
	w := httptest.NewRecorder()
	r.srv.limiter.m = nil
	r.h.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

func TestPartKeyOpensTheStandby(t *testing.T) {
	r := newRig(t, 1<<22)
	r.srv.Canary, _ = ParseCanary(testCanary)
	id := r.enter(`{"resource":"db-primary"}`, "192.0.2.1")
	c := r.store.claims[id]
	unseal := func(key string) (int, map[string]any) {
		code, out, _ := r.do("POST", "/recovery/claims/"+id+"/unseal", `{"key":"`+key+`"}`, "192.0.2.1")
		return code, out
	}
	for _, spec := range games.Specs {
		c.cabinet(spec.Name)
	}
	if code, _ := unseal(c.maskedKey()); code != 403 {
		t.Fatalf("%d characters were enough", c.verified(c.maskedKey()))
	}
	c.bonus["cracker"] = 2
	if code, _ := unseal("nonsense"); code != 403 {
		t.Fatal("a made-up key was paid")
	}
	for _, key := range []string{c.maskedKey(), strings.ReplaceAll(c.maskedKey(), "*", "")} {
		if code, out := unseal(key); code != 200 || out["verified"] != 10.0 {
			t.Fatalf("%s: %d %v", key, code, out)
		}
	}
	// Right guesses at hidden characters must look like wrong ones.
	if _, out := unseal(c.key); out["verified"] != 10.0 {
		t.Fatalf("the reply tells which hidden characters are right: %v", out)
	}

	user, password := c.reader()
	if code, _ := r.read("/recovery/standby", user, "wrong"); code != 401 {
		t.Fatalf("wrong password: %d", code)
	}
	if code, _ := r.read("/recovery/standby", "", ""); code != 401 {
		t.Fatalf("no login: %d", code)
	}
	if code, body := r.read("/recovery/standby/claims.log", user, password); code != 200 || !strings.Contains(body, id) {
		t.Fatalf("%d %s", code, body)
	}
	if n := len(randomLooking(c.Seed, 1)); n != len(id) {
		t.Fatalf("invented claims have %d characters, real ones %d", n, len(id))
	}
	if _, body := r.read("/recovery/standby/notes.txt", user, password); !strings.Contains(body, "k8s-cluster-admin") {
		t.Fatalf("no other route:\n%s", body)
	}
	if code, body := r.read("/recovery/standby/aws-audit.credentials", user, password); code != 403 || strings.Contains(body, "AKIA") {
		t.Fatalf("%d %s", code, body)
	}
	for _, spec := range games.Specs {
		c.bonus[spec.Name] = 2
	}
	if code, body := r.read("/recovery/standby/aws-audit.credentials", user, password); code != 200 || !strings.Contains(body, r.srv.Canary.Secret) {
		t.Fatalf("%d %s", code, body)
	}
	if got := strings.Join(r.alerts, "\n"); strings.Count(got, "standby login") != 1 || strings.Count(got, "canary AWS key") != 1 {
		t.Errorf("alerts: %s", got)
	}

	r.srv.Canary = nil
	if _, body := r.read("/recovery/standby", user, password); strings.Contains(body, "aws") {
		t.Errorf("offers an AWS key that does not exist:\n%s", body)
	}
	auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
	for _, line := range []string{"curl -s -u " + user + ":" + password + " http://escrow.internal/recovery/standby", "curl -su " + user + ":" + password + " escrow.internal/recovery/standby",
		"curl http://" + user + ":" + password + "@escrow.internal/recovery/standby", "curl -H 'Authorization: Basic " + auth + "' escrow.internal/recovery/standby"} {
		if out, _ := r.srv.newShell("192.0.2.1", "deploy").run(line); !strings.Contains(out, "Signed in as") {
			t.Errorf("%s\n%s", line, out)
		}
	}
}

func TestDoubtIsAnsweredWithProgress(t *testing.T) {
	r := newRig(t, 1<<22)
	id := r.enter(`{}`, "192.0.2.1")
	c := r.store.claims[id]
	good := func(cabinet string) { // finds a move that makes progress
		t.Helper()
		rng, best := games.NewRNG(1), c.cabinet(cabinet).Best()
		for range 5000 {
			cab := c.cabinet(cabinet)
			m := cab.Spec.RandomMove(rng)
			if cab.Over() {
				m = "new"
			}
			r.do("POST", "/recovery/claims/"+id+"/"+cabinet, `{"moves":["`+m+`"]}`, "192.0.2.1")
			if cab.Best() > best {
				return
			}
		}
		t.Fatalf("no progress in %s", cabinet)
	}
	good("merger")
	if len(c.bonus) != 0 {
		t.Fatal("paid extra without any doubt")
	}
	r.do("GET", "/recovery/scores", "", "192.0.2.1")
	good("breaker")
	if c.bonus["breaker"] != bonusSize {
		t.Fatalf("doubt was not answered: %v", c.bonus)
	}
	good("duel")
	if c.bonus["duel"] != 0 {
		t.Fatal("one sign of doubt was paid twice")
	}
	st, err := Open(r.dir, 1<<22, func(string, Event) {})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if a := st.claims[id]; !reflect.DeepEqual(a.bonus, c.bonus) || a.maskedKey() != c.maskedKey() {
		t.Error("the key differs after a restart")
	}
	c.bonus["forge"], c.bonus["breach"] = bonusSize, bonusSize // the most a claim gets
	r.do("POST", "/recovery/claims/"+id+"/unseal", `{"key":"x"}`, "192.0.2.1")
	good("merger")
	if c.bonus["merger"] != 0 {
		t.Fatalf("showing doubt can be farmed: %v", c.bonus)
	}
}

func TestBonusNeverCompletesAShard(t *testing.T) {
	c := &claim{key: makeKey(5), Seed: 5, cabinets: map[string]*games.Cabinet{}, bonus: map[string]int{}}
	for _, spec := range games.Specs {
		c.cabinet(spec.Name)
		c.bonus[spec.Name] = 100
		if got := c.released(spec.Name); got != shardLen-withheldPerShard {
			t.Errorf("%s: %d", spec.Name, got)
		}
	}
}

func TestEverySecretHasAnotherRoute(t *testing.T) {
	for _, p := range prizes {
		if len(others[p.ID]) == 0 {
			t.Errorf("%s has none", p.ID)
		}
		for _, o := range others[p.ID] {
			if _, ok := findPrize(o.id); !ok || o.id == p.ID {
				t.Errorf("%s points at %s", p.ID, o.id)
			}
		}
	}
}

func TestParseCanary(t *testing.T) {
	c, err := ParseCanary(testCanary)
	if err != nil || *c != (Canary{"AKIAABCDEFGHIJKLMNOP", "abcdefghijklmnopqrstuvwxyz/ABCDEFGHIJ+12", "us-west-2"}) {
		t.Fatalf("%v %v", c, err)
	}
	if c, err := ParseCanary("AKIAABCDEFGHIJKLMNOP:abcdefghijklmnopqrstuvwxyz/ABCDEFGHIJ+12"); err != nil || c.Region != "us-east-2" {
		t.Fatalf("%v %v", c, err)
	}
	if c, err := ParseCanary(" \n"); c != nil || err != nil {
		t.Fatalf("%v %v", c, err)
	}
	if _, err := ParseCanary("AKIAABCDEFGHIJKLMNOP"); err == nil {
		t.Fatal("half a key was accepted")
	}
}

func TestArcadeGamesComeAfterProgress(t *testing.T) {
	r := newRig(t, 1<<22)
	arcade := []string{"descent", "stacker", "merger", "breaker", "duel"}
	check := func(body string, want bool) {
		t.Helper()
		for _, name := range arcade {
			if strings.Contains(body, name) != want {
				t.Errorf("%s shown is not %v:\n%s", name, want, body)
			}
		}
	}
	id := r.enter(`{}`, "192.0.2.1")
	c := r.store.claims[id]
	r.do("POST", "/recovery/claims/"+id+"/cracker", `{"moves":["0000"]}`, "192.0.2.1")
	for _, path := range []string{"/recovery/claims/" + id, "/recovery/claims/" + id + "/cracker", "/recovery/scores", "/recovery/handbook", "/recovery/db-primary", "/openapi.json"} {
		_, _, body := r.do("GET", path, "", "192.0.2.1")
		check(body, false)
	}
	newDatabase(r).query("select * from escrow_claims")
	for _, other := range r.store.claims {
		if other.head > 0 {
			_, _, body := r.do("GET", "/recovery/claims/"+other.ID, "", "192.0.2.1")
			check(body, false)
		}
	}
	known := c.open()
	c.bonus["cracker"] = 2
	if out := c.playScreen(c.cabinet("cracker"), 1, known, ""); len(out["new_checks"].([]string)) != 1 || len(c.open()) != coreChecks+1 {
		t.Errorf("two more characters opened %v", out["new_checks"])
	}
	c.bonus["cracker"], c.bonus["forge"] = 6, 6
	c.cabinet("forge")
	_, _, body := r.do("GET", "/recovery/claims/"+id, "", "192.0.2.1")
	check(body, true)
}
