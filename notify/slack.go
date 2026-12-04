package notify

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// slackTextLimit keeps attachment text safely below Slack's ~4000-byte rendering cap.
const slackTextLimit = 3800

// slackChannel implements Slack Incoming Webhooks.
type slackChannel struct{}

func (slackChannel) Kind() string { return KindSlack }

// Slack Incoming Webhooks allow roughly 1 message per second per webhook.
func (slackChannel) DefaultRatePerMin() int { return 60 }

func (slackChannel) SecretKeys() []string      { return []string{"webhook"} }
func (slackChannel) DestinationKeys() []string { return []string{"webhook"} }

func (slackChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("missing Slack Webhook URL")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("invalid Slack Webhook URL: %w", err)
	}
	return nil
}

func slackColor(m Message) string {
	highest := ""
	for _, it := range m.Items {
		if SeverityRank(it.Severity) > SeverityRank(highest) {
			highest = it.Severity
		}
	}
	switch highest {
	case "critical":
		return "#dc2626"
	case "high":
		return "#ea580c"
	case "medium":
		return "#eab308"
	case "low":
		return "#2563eb"
	default:
		return "#64748b"
	}
}

func (c slackChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	title := markdownTitle(m)
	body, kept := markdownBody(m, slackTextLimit)
	username := cfgString(cfg, "username")
	if username == "" {
		username = "LARVA"
	}

	payload := map[string]any{
		"text":     title,
		"username": username,
		"attachments": []map[string]any{
			{
				"color":     slackColor(m),
				"title":     title,
				"text":      body,
				"mrkdwn_in": []string{"text"},
				"footer":    "LARVA Autonomous Security",
			},
		},
	}
	if ch := cfgString(cfg, "channel"); ch != "" {
		payload["channel"] = ch
	}

	raw, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload)
	if err != nil {
		return 0, err
	}
	// Slack webhooks return plain text "ok" on success; non-empty unexpected text is still 200 OK.
	if s := strings.TrimSpace(string(raw)); s != "" && !strings.EqualFold(s, "ok") && !strings.HasPrefix(s, "{") {
		return 0, Permanent(fmt.Errorf("Slack webhook unexpected response: %s", snippet(raw)))
	}
	return kept, nil
}
