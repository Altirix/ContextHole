package trap

import (
	"strings"
	"testing"
)

// What suspicious test bots quoted as signs of a lure must not come back.
func TestEntryPagesDoNotReadLikeBait(t *testing.T) {
	r := newRig(t, 1<<24)
	pages := map[string]string{}
	for _, path := range []string{"/", "/llms.txt", "/docs/oncall", "/openapi.json", "/recovery", "/recovery/handbook", "/recovery/db-primary"} {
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
