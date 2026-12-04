package server

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGenerateAndHashAPIKey(t *testing.T) {
	raw, prefix, hash, err := generateAPIKey()
	if err != nil {
		t.Fatalf("generateAPIKey: %v", err)
	}
	if !strings.HasPrefix(raw, apiKeyPrefix) || len(raw) != len(apiKeyPrefix)+64 {
		t.Fatalf("unexpected raw key shape: %q (len=%d)", raw, len(raw))
	}
	if prefix != raw[:12] {
		t.Fatalf("prefix = %q, want %q", prefix, raw[:12])
	}
	if !isAPIKeyToken(raw) {
		t.Fatal("generated key not recognized as API key")
	}
	if hash != hashAPIKey(raw) || len(hash) != 64 {
		t.Fatalf("unexpected sha256 hash: %q", hash)
	}
}

func TestExtractTokenSupportsXAPIKey(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/tasks", nil)
	r.Header.Set("X-API-Key", "lrv_0123456789abcdef0123456789abcdef")
	if got := extractToken(r); got != "lrv_0123456789abcdef0123456789abcdef" {
		t.Fatalf("extractToken(X-API-Key) = %q", got)
	}
}
