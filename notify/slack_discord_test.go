package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSlackChannelSend(t *testing.T) {
	t.Setenv(LarvaAllowLocalTargetsEnv, "1")
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	ch, ok := Get(KindSlack)
	if !ok {
		t.Fatal("slack channel not registered")
	}
	kept, err := ch.Send(context.Background(), map[string]any{
		"webhook": srv.URL,
		"channel": "#sec-alerts",
	}, Message{
		Items: []Item{{
			FindingID: 1,
			Name:      "SQL Injection",
			Severity:  "critical",
			Summary:   "Boolean SQLi on /api/users",
		}},
	})
	if err != nil || kept != 1 {
		t.Fatalf("slack send: kept=%d err=%v", kept, err)
	}
	if got["channel"] != "#sec-alerts" || got["username"] != "LARVA" {
		t.Fatalf("unexpected slack payload: %+v", got)
	}
	atts, ok := got["attachments"].([]any)
	if !ok || len(atts) != 1 {
		t.Fatalf("missing attachments: %+v", got)
	}
	att := atts[0].(map[string]any)
	if att["color"] != "#dc2626" {
		t.Fatalf("critical color = %v, want #dc2626", att["color"])
	}
}

func TestDiscordChannelSend(t *testing.T) {
	t.Setenv(LarvaAllowLocalTargetsEnv, "1")
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		w.WriteHeader(204)
	}))
	defer srv.Close()

	ch, ok := Get(KindDiscord)
	if !ok {
		t.Fatal("discord channel not registered")
	}
	kept, err := ch.Send(context.Background(), map[string]any{
		"webhook": srv.URL,
	}, Message{
		Items: []Item{{
			FindingID: 2,
			Name:      "SSRF to Metadata",
			Severity:  "high",
			Summary:   "Webhook fetches internal IP",
		}},
	})
	if err != nil || kept != 1 {
		t.Fatalf("discord send: kept=%d err=%v", kept, err)
	}
	if got["username"] != "LARVA" {
		t.Fatalf("unexpected discord payload: %+v", got)
	}
	embeds, ok := got["embeds"].([]any)
	if !ok || len(embeds) != 1 {
		t.Fatalf("missing embeds: %+v", got)
	}
	embed := embeds[0].(map[string]any)
	if int(embed["color"].(float64)) != 0xea580c {
		t.Fatalf("high color = %v, want %d", embed["color"], 0xea580c)
	}
}
