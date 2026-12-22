package trap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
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
				slog.Error("webhook failed", "err", err)
				continue
			}
			resp.Body.Close()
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
	detail := fmt.Sprintf("%s\nfrom %s, looking for: %s", text, e.IP, orNone(e.Prize))
	if e.Placement != "" {
		detail += "\nlure planted at: " + e.Placement
	}
	if e.Reason != "" {
		detail += "\nstated reason: " + e.Reason
	}
	switch format {
	case "slack":
		// Escaping stops an attacker's text from becoming a mention or a link.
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
