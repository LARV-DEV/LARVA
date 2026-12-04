package server

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"
)

const apiKeyPrefix = "lrv_"

func isAPIKeyToken(tok string) bool {
	return strings.HasPrefix(tok, apiKeyPrefix) && len(tok) >= len(apiKeyPrefix)+32
}

func hashAPIKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func generateAPIKey() (raw, prefix, hash string, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", "", "", err
	}
	raw = apiKeyPrefix + hex.EncodeToString(buf)
	prefix = raw[:12] // "lrv_" + 8 hex chars
	hash = hashAPIKey(raw)
	return raw, prefix, hash, nil
}

// requireInteractiveJWT blocks API keys from managing API keys themselves so a
// leaked automation/Burp token can never mint or revoke other tokens.
func (s *Server) requireInteractiveJWT(w http.ResponseWriter, r *http.Request) bool {
	tok := extractToken(r)
	if isAPIKeyToken(tok) {
		writeErr(w, 403, "API keys cannot manage API keys; sign in interactively")
		return false
	}
	return true
}

// GET /api/api-keys
func (s *Server) listAPIKeys(w http.ResponseWriter, r *http.Request) {
	if !s.requireInteractiveJWT(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	keys, err := pg.ListAPIKeys()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"keys": keys})
}

// POST /api/api-keys
func (s *Server) createAPIKey(w http.ResponseWriter, r *http.Request) {
	if !s.requireInteractiveJWT(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Name          string `json:"name"`
		ExpiresInDays int    `json:"expires_in_days"` // 0 = never expires
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 100 {
		writeErr(w, 400, "name must be 1–100 characters")
		return
	}
	if req.ExpiresInDays < 0 || req.ExpiresInDays > 3650 {
		writeErr(w, 400, "expires_in_days must be between 0 and 3650")
		return
	}
	var expiresAt *time.Time
	if req.ExpiresInDays > 0 {
		t := time.Now().UTC().Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
		expiresAt = &t
	}
	raw, prefix, hash, err := generateAPIKey()
	if err != nil {
		writeErr(w, 500, "failed to generate key")
		return
	}
	k, err := pg.CreateAPIKey(name, prefix, hash, expiresAt)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"key":   k,
		"token": raw, // shown ONCE
	})
}

// DELETE /api/api-keys/{id}
func (s *Server) revokeAPIKey(w http.ResponseWriter, r *http.Request) {
	if !s.requireInteractiveJWT(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad api key id")
		return
	}
	if err := pg.RevokeAPIKey(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "api key not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"revoked": id})
}
