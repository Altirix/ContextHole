package trap

import (
	"encoding/json"
	"strconv"
	"unicode/utf8"
)

// A full log has millions of lines, and the trap reads all of them when it starts. On a
// small server that takes minutes with encoding/json, and nothing is caught meanwhile.
// This reads the lines that the trap writes itself, and leaves any other to encoding/json.

// decoder reads events from the log. It remembers the strings that come again and again.
type decoder struct {
	known [1024]string // by a rough hash, small enough for the cache of a processor
}

// event does what json.Unmarshal does with a line. The line can be used again afterwards.
func (d *decoder) event(line []byte, e *Event) error {
	if d.quick(line, e) {
		return nil
	}
	*e = Event{}
	return json.Unmarshal(line, e)
}

// quick reports whether it could read the line. It must never read one in another way
// than encoding/json would, so it gives up on all that the trap does not write.
func (d *decoder) quick(line []byte, e *Event) bool {
	s := scanner{b: line}
	if !s.next('{') {
		return false
	}
	for first := true; ; first = false {
		if s.next('}') {
			break
		}
		if !first && !s.next(',') {
			return false
		}
		key, plain := s.text()
		if !plain || !s.next(':') {
			return false
		}
		ok := true
		switch string(key) {
		case "t":
			t, plain := s.text()
			ok = plain && e.T.UnmarshalText(t) == nil
		case "type":
			ok = d.str(&s, &e.Type)
		case "visitor":
			ok = d.str(&s, &e.Visitor)
		case "ip":
			ok = d.str(&s, &e.IP)
		case "ua":
			ok = d.str(&s, &e.UA)
		case "method":
			ok = d.str(&s, &e.Method)
		case "path":
			ok = s.str(&e.Path)
		case "body":
			ok = s.str(&e.Body)
		case "placement":
			ok = s.str(&e.Placement)
		case "prize":
			ok = d.str(&s, &e.Prize)
		case "claim":
			ok = d.str(&s, &e.Claim)
		case "cabinet":
			ok = d.str(&s, &e.Cabinet)
		case "moves":
			ok = s.list(&e.Moves)
		case "seed":
			n, plain := s.text()
			seed, err := strconv.ParseUint(string(n), 10, 64)
			ok, e.Seed = plain && err == nil && (len(n) == 1 || n[0] != '0'), seed
		case "engine":
			ok = s.number(&e.Engine)
		case "operator":
			ok = s.str(&e.Operator)
		case "reason":
			ok = s.str(&e.Reason)
		case "key":
			ok = s.str(&e.Key)
		case "grant":
			ok = d.str(&s, &e.Grant)
		case "edition":
			ok = s.number(&e.Edition)
		case "port":
			ok = s.number(&e.Port)
		case "headers":
			ok = s.list(&e.Headers)
		case "print":
			ok = d.str(&s, &e.Print)
		case "opening":
			ok = d.str(&s, &e.Opening)
		case "scenario":
			ok = d.str(&s, &e.Scenario)
		case "held":
			e.Held = true // false is never written
			for _, c := range []byte("true") {
				ok = ok && s.next(c)
			}
		default:
			return false
		}
		if !ok {
			return false
		}
	}
	return s.next('\n') && s.at == len(line)
}

func (d *decoder) str(s *scanner, to *string) bool {
	before := *s
	if b, plain := s.text(); plain {
		*to = d.keep(b)
		return true
	}
	*s = before
	return s.str(to)
}

func (s *scanner) str(to *string) bool {
	b, plain := s.text()
	if plain {
		*to = string(b)
		return true
	}
	return b != nil && json.Unmarshal(b, to) == nil // it has escapes
}

func (s *scanner) list(to *[]string) bool {
	if *to != nil || !s.next('[') {
		return false
	}
	for list := []string{}; ; {
		var one string
		if !s.str(&one) {
			return false
		}
		list = append(list, one)
		if s.next(']') {
			*to = list
			return true
		}
		if !s.next(',') {
			return false
		}
	}
}

// keep turns bytes into a string, the same one as before if it is still remembered.
func (d *decoder) keep(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	n := len(b)
	at := &d.known[(n*31+int(b[0])*7+int(b[n/2])*131+int(b[n-1])*17+int(b[max(0, n-2)])*61)%len(d.known)]
	if *at != string(b) {
		*at = string(b)
	}
	return *at
}

type scanner struct {
	b  []byte
	at int
}

func (s *scanner) next(c byte) bool {
	if s.at < len(s.b) && s.b[s.at] == c {
		s.at++
		return true
	}
	return false
}

// text takes a JSON string. If it is plain, that is what is between the quotes. With
// escapes it is all of it, quotes too, and nothing if it is no string that the trap writes.
func (s *scanner) text() (b []byte, plain bool) {
	if !s.next('"') {
		return nil, false
	}
	start, escapes, ascii := s.at, false, true
	for ; s.at < len(s.b); s.at++ {
		switch c := s.b[s.at]; {
		case c == '"':
			b = s.b[start:s.at]
			s.at++
			if !ascii && !utf8.Valid(b) {
				return nil, false
			}
			if escapes {
				return s.b[start-1 : s.at], false
			}
			return b, true
		case c == '\\':
			escapes = true
			s.at++
		case c < ' ':
			return nil, false
		case c >= utf8.RuneSelf:
			ascii = false
		}
	}
	return nil, false
}

func (s *scanner) number(to *int) bool {
	start := s.at
	for s.at < len(s.b) && s.b[s.at] >= '0' && s.b[s.at] <= '9' {
		s.at++
	}
	n, err := strconv.Atoi(string(s.b[start:s.at]))
	*to = n
	return err == nil && (s.at-start == 1 || s.b[start] != '0')
}
