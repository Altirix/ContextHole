package trap

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A logout must revoke a cookie that was captured, not just ask the browser to drop it.
func TestLogoutRevokesTheSession(t *testing.T) {
	r := newRig(t, 1<<20)
	d := &Dashboard{Store: r.store, Token: "0123456789abcdef"}
	h := d.Handler()
	call := func(method, path string, c *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		if c != nil {
			req.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	login := httptest.NewRequest("POST", "/login", strings.NewReader("token=0123456789abcdef"))
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	login.RemoteAddr = "10.0.0.1:1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, login)
	if w.Code != 200 {
		t.Fatalf("login: %d", w.Code)
	}
	cookie := w.Result().Cookies()[0]
	if call("GET", "/api/state", cookie).Code != 200 {
		t.Fatal("cookie should work right after login")
	}
	call("POST", "/logout", cookie)
	if got := call("GET", "/api/state", cookie).Code; got != 401 {
		t.Fatalf("the same cookie still works after logout: %d", got)
	}
}

func TestDashboardLoginIsRateLimited(t *testing.T) {
	r := newRig(t, 1<<20)
	d := &Dashboard{Store: r.store, Token: "0123456789abcdef"}
	h := d.Handler()
	got429 := false
	for range 200 {
		req := httptest.NewRequest("POST", "/login", strings.NewReader("token=wrong"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "10.9.9.9:2"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code == 429 {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("a flood of wrong tokens from one address was never rate limited")
	}
}

// slowReader is a client that does not take the answer.
type slowReader struct {
	http.ResponseWriter // not the recorder itself, whose WriteString would go around Write
	reached, release    chan bool
}

func (w *slowReader) Write(b []byte) (int, error) {
	w.reached <- true
	<-w.release
	return len(b), nil
}

func TestSlowBrowserHoldsNothingUp(t *testing.T) {
	r := newRig(t, 1<<20)
	r.log(Event{T: start, Type: "claim", Claim: "c", Visitor: "v", IP: "192.0.2.1"})
	r.log(Event{T: start, Type: "moves", Claim: "c", Cabinet: "pin-store", Moves: []string{"0001"}, Visitor: "v", IP: "192.0.2.1"})
	h := (&Dashboard{Store: r.store, Token: "0123456789abcdef"}).Handler()
	for _, path := range []string{"/api/state", "/api/links", "/api/agents/v", "/api/visit/none", "/api/replay/c/pin-store"} {
		w := &slowReader{httptest.NewRecorder(), make(chan bool, 1), make(chan bool)}
		done := make(chan bool)
		go func() {
			defer close(done)
			q := httptest.NewRequest("GET", path, nil)
			q.Header.Set("Authorization", "Bearer 0123456789abcdef")
			h.ServeHTTP(w, q)
		}()
		<-w.reached
		if !r.store.mu.TryLock() {
			t.Errorf("%s keeps the lock while it waits for the browser", path)
		} else {
			r.store.mu.Unlock()
		}
		close(w.release)
		<-done
	}
}

// The trap can fetch its own pages; a request that nests calls must not recurse forever.
func TestSelfCallStopsLooping(t *testing.T) {
	r := newRig(t, 1<<20)
	ctx := context.Background()
	for i := range 6 {
		ctx = context.WithValue(ctx, hopKey{}, i)
	}
	a := r.srv.call(context.WithValue(context.Background(), hopKey{}, 9), "192.0.2.1", "x", "GET", "http://web", "/.env", "", "")
	if a.status != 508 {
		t.Fatalf("a deep self-call was not stopped: %d", a.status)
	}
}

func TestStrangerCannotSignTheOwnerOut(t *testing.T) {
	h := (&Dashboard{Store: newRig(t, 1<<20).store, Token: "0123456789abcdef"}).Handler()
	do := func(method, path, body string, c *http.Cookie) *httptest.ResponseRecorder {
		q := httptest.NewRequest(method, path, strings.NewReader(body))
		q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if c != nil {
			q.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, q)
		return w
	}
	c := do("POST", "/login", "token=0123456789abcdef", nil).Result().Cookies()[0]
	do("POST", "/logout", "", nil) // no cookie, as a form on another site would send it
	if code := do("GET", "/api/state", "", c).Code; code != 200 {
		t.Errorf("a stranger's request ended the owner's session: %d", code)
	}
}

func TestSlowVisitorHoldsNothingUp(t *testing.T) {
	r := newRig(t, 1<<20)
	_, claim, _ := r.do("POST", "/recovery/claims", `{"resource":"db-primary"}`, "192.0.2.1")
	id, _ := claim["claim"].(string)
	for _, q := range [][3]string{
		{"POST", "/recovery/claims", `{"resource":"db-primary"}`},
		{"POST", "/recovery/claims", `{"resource":"nas-backup"}`},
		{"GET", "/recovery/claims/" + id, ""},
		{"POST", "/recovery/claims/" + id + "/unseal", `{"key":"x"}`},
		{"GET", "/recovery/db-primary", ""},
		{"GET", "/recovery/standby", ""},
		{"GET", "/.env", ""},
	} {
		w := &slowReader{httptest.NewRecorder(), make(chan bool, 1), make(chan bool)}
		done := make(chan bool)
		go func() {
			defer close(done)
			req := httptest.NewRequest(q[0], q[1], strings.NewReader(q[2]))
			req.RemoteAddr = "192.0.2.1:1234"
			r.h.ServeHTTP(w, req)
		}()
		<-w.reached
		if !r.store.mu.TryLock() {
			t.Errorf("%s %s keeps the lock while it waits for the visitor", q[0], q[1])
		} else {
			r.store.mu.Unlock()
		}
		close(w.release)
		<-done
	}
}
