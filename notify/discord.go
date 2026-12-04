package notify

import (
	"context"
	"errors"
	"fmt"
)

// discordDescLimit stays safely under Discord's 4096-character embed description cap.
const discordDescLimit = 3800

// discordChannel implements Discord Incoming Webhooks with severity-colored embeds.
type discordChannel struct{}

func (discordChannel) Kind() string { return KindDiscord }

// Discord webhooks allow ~30 requests per 60 seconds per channel.
func (discordChannel) DefaultRatePerMin() int { return 30 }

func (discordChannel) SecretKeys() []string      { return []string{"webhook"} }
func (discordChannel) DestinationKeys() []string { return []string{"webhook"} }

func (discordChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("missing Discord Webhook URL")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("invalid Discord Webhook URL: %w", err)
	}
	return nil
}

func discordColor(m Message) int {
	highest := ""
	for _, it := range m.Items {
		if SeverityRank(it.Severity) > SeverityRank(highest) {
			highest = it.Severity
		}
	}
	switch highest {
	case "critical":
		return 0xdc2626
	case "high":
		return 0xea580c
	case "medium":
		return 0xeab308
	case "low":
		return 0x2563eb
	default:
		return 0x64748b
	}
}

func (c discordChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	title := markdownTitle(m)
	if len(title) > 250 {
		title = title[:247] + "..."
	}
	body, kept := markdownBody(m, discordDescLimit)
	username := cfgString(cfg, "username")
	if username == "" {
		username = "LARVA"
	}

	payload := map[string]any{
		"username": username,
		"embeds": []map[string]any{
			{
				"title":       title,
				"description": body,
				"color":       discordColor(m),
				"footer": map[string]any{
					"text": "LARVA Autonomous Security",
				},
			},
		},
	}

	if _, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload); err != nil {
		return 0, err
	}
	return kept, nil
}
