package trap

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

var everyField = Event{T: time.Date(2026, 12, 24, 9, 8, 7, 654321, time.UTC), Type: "moves", Visitor: "a1", IP: "192.0.2.1", UA: "curl/8 \"x\"",
	Method: "GET", Path: "/a?b=<c>&d", Body: "one\ntwo\t\\ \u2028 é 漢 \x01", Placement: "web-01", Prize: "db", Claim: "c1", Cabinet: "pin-store",
	Moves: []string{"0123", "cat \"x\"", "", "é"}, Seed: 1<<64 - 1, Engine: 4, Operator: "me", Reason: "why", Key: "k", Grant: "standby", Edition: 3,
	Port: 8080, Headers: []string{"Host: x", "Accept: */*"}, Print: "ja4 t13d", Opening: "open-runbook", Scenario: "training-run", Held: true}

// The quick way has to know every field, or a new one would make each start slow again.
func TestQuickDecoderReadsWhatTheTrapWrites(t *testing.T) {
	all := reflect.ValueOf(everyField)
	for i := range all.NumField() {
		if f := all.Type().Field(i); f.IsExported() && all.Field(i).IsZero() {
			t.Fatalf("everyField has no %s", f.Name)
		}
	}
	d := decoder{}
	for _, want := range []Event{everyField, {T: everyField.T, Type: "probe", Visitor: "b", IP: "2001:db8::1"}} {
		line, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		line = append(line, '\n')
		var e Event
		if !d.quick(line, &e) || !reflect.DeepEqual(e, want) {
			t.Errorf("read %+v\nfrom %s", e, line)
		}
		for i := range line { // nothing may point at a line that is used again
			line[i] = 'x'
		}
		if !reflect.DeepEqual(e, want) {
			t.Error("the event changed with the line")
		}
	}
}

func FuzzDecoder(f *testing.F) {
	line, _ := json.Marshal(everyField)
	f.Add(append(line, '\n'))
	for _, s := range []string{`{}`, `{"type":"a","type":"b"}`, `{"seed":"007"}`, `{"seed":"-0"}`, `{"port":01}`, `{"port":-1}`, `{"port":1.0}`, `{"port":99999999999999999999}`,
		`{"moves":[]}`, `{"moves":["a"],"moves":["b","c"]}`, `{"moves":null}`, `{"Type":"a"}`, `{"held":false}`, `{"held":truex}`, `{"body":"\ud83d\ude00\ud800"}`, `{"body":"\q"}`,
		`{"body":"a\"}`, "{\"body\":\"\xff\"}", `{"t":"2026-12-24T01:02:03+01:00"}`, `{"t":"2026-12-24"}`, `{"t":""}`, `{"t":null}`, `{"type":"a",}`, `{,"type":"a"}`, `{"type":"a"}}`, ` {"type": "a"}`, `{"page":"/"}`} {
		f.Add([]byte(s + "\n"))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		var got, want Event
		if !(&decoder{}).quick(line, &got) {
			return // encoding/json reads it
		}
		if err := json.Unmarshal(line, &want); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("read %+v\nwant %+v, %v", got, want, err)
		}
	})
}

func TestLongLinesOfTheLogAreRead(t *testing.T) {
	r := newRig(t, 1<<22)
	body := strings.Repeat("x", 3*maxLogLine)
	for i := range 3 {
		if err := r.store.record(Event{T: start.Add(time.Duration(i) * time.Second), Type: "probe", Visitor: fmt.Sprint(i), IP: "192.0.2.1", Body: body[:len(body)*(i%2)]}); err != nil {
			t.Fatal(err)
		}
	}
	again, err := Open(r.dir, 1<<22, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer shut(again)
	if len(again.visitors) != 3 || again.size != r.store.size {
		t.Errorf("%d visitors, %d bytes of %d", len(again.visitors), again.size, r.store.size)
	}
}

// Deleting reads the whole log, so it must not do that when nothing in it is old enough.
func TestOldestEventIsKnown(t *testing.T) {
	r := newRig(t, 1<<22)
	for i, day := range []int{5, 3, 9} { // the clock was set back
		must(t, r.store.record(Event{T: start.AddDate(0, 0, day), Type: "probe", Visitor: fmt.Sprint("v", i), IP: "192.0.2.1"}))
	}
	oldest := func(s *Store, day int) {
		t.Helper()
		if !s.oldest.Equal(start.AddDate(0, 0, day)) {
			t.Errorf("the oldest event is of %s, want day %d", s.oldest, day)
		}
	}
	oldest(r.store, 3)
	again, err := Open(r.dir, 1<<22, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldest(again, 3)
	must(t, again.Close())
	if n, err := r.store.Expire(start.AddDate(0, 0, 4)); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	oldest(r.store, 5)
	if n, err := r.store.Expire(start.AddDate(0, 0, 6)); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	oldest(r.store, 9)
}

// The words only save time. They may never let a secret through.
func FuzzSecretHeaders(f *testing.F) {
	for _, s := range []string{"X-Api-Key", "x-accesskey", "Accept", "Cookie", "Bearer abc", "x BASIC  y", "eyJhbGciOi", "http://a:b@c", "-----BEGIN KEY", "gzip, deflate", "\u212aey apikey x", "digest\u00a0x", "ba\u017fic x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if holds(secretName, secretNames, s) != secretName.MatchString(s) || holds(secretValue, secretValues, s) != secretValue.MatchString(s) {
			t.Fatalf("%q", s)
		}
	})
}
