package db

import (
	"os"
	"path/filepath"
	"testing"
)

// A corrupt DB must be reported, not silently replaced by an empty list on the
// next Add().
func TestOpen_CorruptFileReturnsError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hashes.db")
	if err := os.WriteFile(path, []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("expected an error for a corrupt credential DB")
	}
}

func TestOpen_MissingFileIsFine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.db")
	d, err := Open(path)
	if err != nil {
		t.Fatalf("missing DB should not error: %v", err)
	}
	if d.Count() != 0 {
		t.Fatalf("fresh DB should be empty")
	}
	if err := d.Add(Entry{Username: "bob", Domain: "CORP", Hash: "x"}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	reopened, err := Open(path)
	if err != nil || reopened.Count() != 1 || !reopened.HasUser("BOB", "corp") {
		t.Fatalf("round-trip failed: err=%v count=%d", err, reopened.Count())
	}
}

// HasCapture dedups on the exact (account+hash), not just the account: an
// identical hash re-captured is a duplicate, but a different hash for the
// same account is new. This backs go-responder's "don't pollute the DB with
// repeat captures, but keep genuinely different hashes" behavior.
func TestHasCapture_DedupByHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.db")
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	h1 := "jon::ADMR:1111:aaaa:bbbb"
	if d.HasCapture("jon", "ADMR", h1) {
		t.Fatal("empty DB should not have the capture")
	}
	if err := d.Add(Entry{Username: "jon", Domain: "ADMR", Version: "NTLMv2", Hash: h1}); err != nil {
		t.Fatal(err)
	}
	// Same account + same hash -> already present (would be skipped).
	if !d.HasCapture("jon", "ADMR", h1) {
		t.Error("identical hash should be seen as already captured")
	}
	// Same account, DIFFERENT hash (e.g. a new random challenge) -> new.
	h2 := "jon::ADMR:2222:cccc:dddd"
	if d.HasCapture("jon", "ADMR", h2) {
		t.Error("a different hash for the same account must be treated as new")
	}
}

// Two different accounts that share a cleartext password must both be kept —
// the dedup key includes the account, so it never collapses them.
func TestHasCapture_SamePasswordDifferentUsers(t *testing.T) {
	d, _ := Open(filepath.Join(t.TempDir(), "h.db"))
	pw := "Autumn2026!"
	d.Add(Entry{Username: "alice", Domain: "ADMR", Version: "CLEARTEXT", Hash: pw})
	if d.HasCapture("bob", "ADMR", pw) {
		t.Error("a second user with the same password must still be new")
	}
	d.Add(Entry{Username: "bob", Domain: "ADMR", Version: "CLEARTEXT", Hash: pw})
	if d.Count() != 2 {
		t.Errorf("both users should be stored, got %d entries", d.Count())
	}
}

// The Workstation (device-under-test hostname) must survive Add + reload.
func TestWorkstation_PersistsAcrossReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.db")
	d, _ := Open(path)
	if err := d.Add(Entry{
		Username: "arya", Domain: "ADMR", Version: "NTLMv2",
		Hash: "arya::ADMR:1:2:3", Workstation: "WS-ARYA-LAPTOP",
	}); err != nil {
		t.Fatal(err)
	}
	// Reopen from disk — the field must round-trip through the JSON file.
	d2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	all := d2.All()
	if len(all) != 1 {
		t.Fatalf("expected 1 entry after reload, got %d", len(all))
	}
	if all[0].Workstation != "WS-ARYA-LAPTOP" {
		t.Errorf("workstation not persisted: got %q", all[0].Workstation)
	}
	// And the dedup set must be rebuilt from disk so a reload-then-recapture
	// of the same hash is still deduped.
	if !d2.HasCapture("arya", "ADMR", "arya::ADMR:1:2:3") {
		t.Error("dedup set not rebuilt from disk on reload")
	}
}
