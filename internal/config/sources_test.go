package config

import (
	"os"
	"path/filepath"
	"testing"
)

// A reload reports exactly which files changed, appeared or vanished,
// and the fingerprint moves only when something did.
func TestSourceChanges(t *testing.T) {
	p := write(t, minimal, oneDomain)
	dd := filepath.Join(filepath.Dir(p), "domains")

	old, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(old.Sources()) != 2 {
		t.Fatalf("want config + one domain file, got %v", old.Sources())
	}
	same, _ := Load(p)
	if old.Fingerprint() != same.Fingerprint() {
		t.Error("an unchanged configuration must keep its fingerprint")
	}

	domain := filepath.Join(dd, "example.com.yaml")
	b, _ := os.ReadFile(domain)
	os.WriteFile(domain, append(b, []byte("\n# edited\n")...), 0o600)
	os.WriteFile(filepath.Join(dd, "example.org.yaml"), b, 0o600)
	os.WriteFile(filepath.Join(dd, "notes.txt"), []byte("ignored"), 0o600)

	cur, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	added, removed, changed := SourceChanges(old, cur)
	if len(added) != 1 || filepath.Base(added[0]) != "example.org.yaml" {
		t.Errorf("added = %v", added)
	}
	if len(changed) != 1 || filepath.Base(changed[0]) != "example.com.yaml" {
		t.Errorf("changed = %v", changed)
	}
	if len(removed) != 0 {
		t.Errorf("removed = %v", removed)
	}
	if old.Fingerprint() == cur.Fingerprint() {
		t.Error("the fingerprint must change with the files")
	}
	if _, _, ch := SourceChanges(cur, cur); len(ch) != 0 {
		t.Error("no change against itself")
	}
}
