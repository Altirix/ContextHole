package trap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	neturl "net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// AlertKinds are what an alert can be about. "play" is everything that is only nice to
// know, such as how long an agent has been playing.
var AlertKinds = []string{"agent", "canary", "lure", "trap", "play"}

// hourly is how many alerts of one kind are posted in an hour. A crowd of visitors must
// not be able to flood a phone, or to bury an alert of another kind. Each planted lure
// has a limit of its own, or one that leaked would hide that another was found.
const (
	hourly        = 20
	hourlyPerLure = 5
	hourlyLures   = 60 // for all of them together
)

// quota counts the alerts that were posted in the current hour.
type quota struct {
	mu   sync.Mutex
	hour time.Time
	n    map[string]int
}

// take reports whether one more may go out, and whether it is the last for this hour.
func (q *quota) take(kind, lure string, now time.Time) (ok, last bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if h := now.Truncate(time.Hour); !h.Equal(q.hour) {
		q.hour, q.n = h, map[string]int{}
	}
	most := hourly
	if kind == "lure" {
		most = hourlyLures
		if q.n[lure]++; q.n[lure] > hourlyPerLure {
			return false, false
		}
		last = q.n[lure] == hourlyPerLure
	}
	q.n[kind]++
	return q.n[kind] <= most, last || q.n[kind] == most
}

// NewAlerter returns a function that logs each alert and, if url is set, posts
// it to a webhook if its kind is in the list. Posting happens in the background.
func NewAlerter(url, format string, kinds []string) func(kind, text string, e Event) {
	queue := make(chan []byte, 200)
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	pauses, between, most := append(slices.Clone(retryAfter), 0), betweenPosts, maxRetryWait
	go func() {
		for body := range queue {
			for _, pause := range pauses {
				again, wait := post(client, url, body)
				time.Sleep(between)
				if !again {
					break
				}
				time.Sleep(max(pause, min(wait, most)))
			}
		}
	}()
	var posted quota
	return func(kind, text string, e Event) {
		e = presentable(e)
		slog.Warn("ALERT "+text, "kind", kind, "ip", e.IP, "visitor", e.Visitor, "placement", e.Placement, "prize", e.Prize)
		if url == "" || !slices.Contains(kinds, kind) {
			return
		}
		ok, last := posted.take(kind, "lure "+e.Placement, time.Now())
		if !ok {
			return
		}
		if last {
			text += ". More of this kind follow only on the dashboard until the next hour"
		}
		body, err := json.Marshal(alertBody(format, text, e))
		if err != nil {
			return
		}
		select {
		case queue <- body:
		default:
			slog.Error("webhook queue is full, alert dropped")
		}
	}
}

// A service that is down for a few minutes should not cost an alert.
var (
	retryAfter   = []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute, 10 * time.Minute}
	betweenPosts = time.Second // chat services refuse faster senders
	maxRetryWait = 10 * time.Minute
)

// post sends one alert. again says whether it is worth another try, and wait how long the
// service wants to be left alone.
func post(client *http.Client, url string, body []byte) (again bool, wait time.Duration) {
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		// The full error has the address in it, and that is a secret.
		var u *neturl.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		slog.Error("webhook failed", "err", err)
		return true, 0
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 300 {
		return false, 0
	}
	slog.Error("webhook refused the alert", "status", resp.StatusCode)
	seconds, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
	return resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500, time.Duration(min(max(seconds, 0), 3600)) * time.Second
}

// presentable leaves nothing in an event that could pass for a link or for words of the
// dashboard. The event comes from the log, and whoever takes over the trap writes that.
func presentable(e Event) Event {
	if a, err := netip.ParseAddr(e.IP); err == nil {
		e.IP = a.WithZone("").String() // a zone can be any text
	} else if e.IP != "" {
		e.IP = "an unknown address"
	}
	if _, known := findPrize(e.Prize); !known {
		e.Prize = ""
	}
	e.Headers = nil
	e.Placement, e.Reason = clean(e.Placement, 80), clean(e.Reason, 1000)
	return e
}

func alertBody(format, text string, e Event) any {
	detail := text
	if e.IP != "" {
		detail += fmt.Sprintf("\nfrom %s, looking for: %s", e.IP, orNone(e.Prize))
	}
	if e.Placement != "" {
		detail += "\nlure planted at: `" + strings.ReplaceAll(e.Placement, "`", "'") + "`"
	}
	if e.Reason != "" {
		// As code, an attacker's text cannot become a link, a mention or markup.
		detail += "\nstated reason: `" + strings.ReplaceAll(e.Reason, "`", "'") + "`"
	}
	switch format {
	case "slack":
		return map[string]any{"text": strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(detail)}
	case "discord":
		return map[string]any{"content": detail, "allowed_mentions": map[string]any{"parse": []string{}}}
	}
	return map[string]any{"alert": text, "event": e}
}

func orNone(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
