package config

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// hashSources fingerprints the files a configuration was built from:
// the main file and every domain file loadDomains would read. Keys are
// paths, values a short SHA-256. Unreadable files are left out (the
// load itself reports them).
func hashSources(path, domainsDir string) map[string]string {
	out := map[string]string{}
	add := func(p string) {
		b, err := os.ReadFile(p)
		if err != nil {
			return
		}
		sum := sha256.Sum256(b)
		out[p] = hex.EncodeToString(sum[:])[:16]
	}
	add(path)
	if entries, err := os.ReadDir(domainsDir); err == nil {
		for _, e := range entries {
			n := e.Name()
			if e.IsDir() || !strings.HasSuffix(n, ".yaml") || strings.HasPrefix(n, ".") {
				continue
			}
			add(filepath.Join(domainsDir, n))
		}
	}
	return out
}

// Sources returns the fingerprint of each file this configuration was
// loaded from (path -> short SHA-256).
func (c *Config) Sources() map[string]string { return c.sources }

// Fingerprint is one short hash over all the source files: equal
// fingerprints mean the same configuration on disk.
func (c *Config) Fingerprint() string {
	keys := make([]string, 0, len(c.sources))
	for k := range c.sources {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k + "=" + c.sources[k] + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// SourceChanges lists the files added, removed and modified between
// two configurations, for the reload audit line.
func SourceChanges(old, cur *Config) (added, removed, changed []string) {
	for p, h := range cur.sources {
		switch oh, ok := old.sources[p]; {
		case !ok:
			added = append(added, p)
		case oh != h:
			changed = append(changed, p)
		}
	}
	for p := range old.sources {
		if _, ok := cur.sources[p]; !ok {
			removed = append(removed, p)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(changed)
	return added, removed, changed
}
