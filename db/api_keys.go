package db

import (
	"database/sql"
	"time"
)

// APIKey is a revocable Personal Access Token (PAT) stored as a SHA-256 hash.
// The raw token is returned only once at creation time and never persisted.
type APIKey struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// CreateAPIKey inserts a new hashed API key and returns its metadata row.
func (d *DB) CreateAPIKey(name, prefix, keyHash string, expiresAt *time.Time) (*APIKey, error) {
	var k APIKey
	err := d.QueryRow(`
		INSERT INTO api_keys(name, prefix, key_hash, expires_at)
		VALUES ($1, $2, $3, $4)
		RETURNING id, name, prefix, created_at, last_used_at, expires_at, revoked_at`,
		name, prefix, keyHash, expiresAt,
	).Scan(&k.ID, &k.Name, &k.Prefix, &k.CreatedAt, &k.LastUsedAt, &k.ExpiresAt, &k.RevokedAt)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

// ListAPIKeys returns all keys (newest first), excluding hashes.
func (d *DB) ListAPIKeys() ([]APIKey, error) {
	rows, err := d.Query(`
		SELECT id, name, prefix, created_at, last_used_at, expires_at, revoked_at
		FROM api_keys
		ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]APIKey, 0)
	for rows.Next() {
		var k APIKey
		if err := rows.Scan(&k.ID, &k.Name, &k.Prefix, &k.CreatedAt, &k.LastUsedAt, &k.ExpiresAt, &k.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// RevokeAPIKey marks an active key as revoked. Returns sql.ErrNoRows if absent.
func (d *DB) RevokeAPIKey(id int64) error {
	res, err := d.Exec(`UPDATE api_keys SET revoked_at = COALESCE(revoked_at, now()) WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// LookupActiveAPIKey verifies a hashed key, checks revocation and expiration,
// touches last_used_at (throttled to avoid hot writes), and returns its prefix.
func (d *DB) LookupActiveAPIKey(keyHash string) (prefix string, ok bool) {
	var id int64
	var lastUsed sql.NullTime
	err := d.QueryRow(`
		SELECT id, prefix, last_used_at
		FROM api_keys
		WHERE key_hash = $1
		  AND revoked_at IS NULL
		  AND (expires_at IS NULL OR expires_at > now())`,
		keyHash,
	).Scan(&id, &prefix, &lastUsed)
	if err != nil {
		return "", false
	}
	if !lastUsed.Valid || time.Since(lastUsed.Time) > time.Minute {
		_, _ = d.Exec(`UPDATE api_keys SET last_used_at = now() WHERE id = $1`, id)
	}
	return prefix, true
}
