// Package db provides a persistent, zero-dependency credential store backed
// by a JSON file.  Thread-safe; deduplicates on the exact capture
// (username+domain+hash) so re-capturing an identical hash never pollutes
// the store, while a genuinely different hash for the same account is kept.
package db

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// Entry is one captured credential.
type Entry struct {
	ID          int64     `json:"id"`
	Timestamp   time.Time `json:"ts"`
	Protocol    string    `json:"protocol"`
	Source      string    `json:"source"`
	Username    string    `json:"username"`
	Domain      string    `json:"domain"`
	Workstation string    `json:"workstation,omitempty"` // client's NTLM Workstation name (device under test), if sent
	Version     string    `json:"version"`               // NTLMv1, NTLMv2, CLEARTEXT, KRB5PA
	Hash        string    `json:"hash"`                  // hashcat-ready string or cleartext password
}

// DB is a persistent credential store.
type DB struct {
	path     string
	mu       sync.Mutex
	entries  []Entry
	seen     map[string]bool // key: userKey(username, domain) — for the distinct-account stat
	seenHash map[string]bool // key: captureKey(username, domain, hash) — for dedup
}

// Open loads (or creates) a DB at path.  A missing file is not an error; a
// corrupt file is, so that Add() can never silently overwrite existing
// captures with an empty list.
func Open(path string) (*DB, error) {
	d := &DB{path: path, seen: make(map[string]bool), seenHash: make(map[string]bool)}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if len(data) > 0 {
			if err := json.Unmarshal(data, &d.entries); err != nil {
				return nil, fmt.Errorf("credential DB %s is corrupt: %w", path, err)
			}
		}
		for _, e := range d.entries {
			d.seen[userKey(e.Username, e.Domain)] = true
			d.seenHash[captureKey(e.Username, e.Domain, e.Hash)] = true
		}
	case os.IsNotExist(err):
		// fresh DB
	default:
		return nil, err
	}
	return d, nil
}

// HasUser reports whether any credential for username@domain is stored.
// Used only for the "N accounts already known" startup statistic.
func (d *DB) HasUser(username, domain string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.seen[userKey(username, domain)]
}

// HasCapture reports whether this exact capture (same account AND same hash)
// is already stored. This is the dedup check: an identical hash re-captured
// is skipped, but a different hash for the same account is still new.
func (d *DB) HasCapture(username, domain, hash string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.seenHash[captureKey(username, domain, hash)]
}

// Add appends e to the DB and flushes to disk.
func (d *DB) Add(e Entry) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	e.ID = int64(len(d.entries) + 1)
	e.Timestamp = time.Now()
	d.entries = append(d.entries, e)
	d.seen[userKey(e.Username, e.Domain)] = true
	d.seenHash[captureKey(e.Username, e.Domain, e.Hash)] = true
	return d.flush()
}

// All returns a snapshot of all entries.
func (d *DB) All() []Entry {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]Entry, len(d.entries))
	copy(out, d.entries)
	return out
}

// Count returns the total number of stored entries.
func (d *DB) Count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.entries)
}

// UniqueUsers returns the number of distinct username@domain pairs stored.
func (d *DB) UniqueUsers() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.seen)
}

func userKey(username, domain string) string {
	// NUL separator: "@" would let ("a@b","c") and ("a","b@c") collide.
	return strings.ToLower(username) + "\x00" + strings.ToLower(domain)
}

// captureKey identifies one distinct capture. It includes the account so two
// different accounts that happen to share a cleartext password are not
// collapsed, and the raw hash so a different hash for the same account is
// kept. The hash is NOT lowercased: NTLM hashes are case-sensitive hex/blob.
func captureKey(username, domain, hash string) string {
	return userKey(username, domain) + "\x00" + hash
}

func (d *DB) flush() error {
	data, err := json.MarshalIndent(d.entries, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(d.path, data, 0600)
}
