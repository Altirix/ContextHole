package trap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	neturl "net/url"
	"strings"
	"time"
)

// NewAlerter returns a function that logs each alert and, if url is set, posts
// it to a webhook. Posting happens in the background and never slows the trap.
func NewAlerter(url, format string) func(string, Event) {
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
	return func(text string, e Event) {
		slog.Warn("ALERT "+text, "ip", e.IP, "visitor", e.Visitor, "placement", e.Placement, "prize", e.Prize)
		if url == "" {
			return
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
		detail += "\nlure planted at: " + e.Placement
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
