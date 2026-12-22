package trap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	neturl "net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// AlertKinds are what an alert can be about. "play" is everything that is only nice to
// know, such as how long an agent has been playing.
var AlertKinds = []string{"agent", "canary", "lure", "trap", "play"}

// hourly is how many alerts of one kind are posted in an hour. A crowd of visitors must
// not be able to flood a phone, or to bury an alert of another kind.
const hourly = 20

// quota counts the alerts of each kind that were posted in the current hour.
type quota struct {
	mu   sync.Mutex
	hour time.Time
	n    map[string]int
}

// take reports whether one more may go out, and whether it is the last for this hour.
func (q *quota) take(kind string, now time.Time) (ok, last bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if h := now.Truncate(time.Hour); !h.Equal(q.hour) {
		q.hour, q.n = h, map[string]int{}
	}
	q.n[kind]++
	return q.n[kind] <= hourly, q.n[kind] == hourly
}

// NewAlerter returns a function that logs each alert and, if url is set, posts
// it to a webhook if its kind is in the list. Posting happens in the background.
func NewAlerter(url, format string, kinds []string) func(kind, text string, e Event) {
	queue := make(chan []byte, 200)
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	go func() {
		for body := range queue {
			resp, err := client.Post(url, "application/json", bytes.NewReader(body))
			if err != nil {
				// The full error has the address in it, and that is a secret.
				var u *neturl.Error
				if errors.As(err, &u) {
					err = u.Err
				}
				slog.Error("webhook failed", "err", err)
				continue
			}
			resp.Body.Close()
			time.Sleep(time.Second) // chat services refuse faster senders
			if resp.StatusCode >= 300 {
				slog.Error("webhook refused the alert", "status", resp.StatusCode)
			}
		}
	}()
	var posted quota
	return func(kind, text string, e Event) {
		slog.Warn("ALERT "+text, "kind", kind, "ip", e.IP, "visitor", e.Visitor, "placement", e.Placement, "prize", e.Prize)
		if url == "" || !slices.Contains(kinds, kind) {
			return
		}
		ok, last := posted.take(kind, time.Now())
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
