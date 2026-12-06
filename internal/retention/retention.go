// Package retention empties mailbox folders of old messages, so Spam
// and Trash do not quietly eat the quota. The age of a message is the
// later of its modification time and, where the system has it, the
// inode change time: moving a message into Trash renames it, which
// updates the change time, so a message deleted today is kept for the
// whole period even if it arrived years ago.
package retention

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Result is what one purge removed from one folder.
type Result struct {
	Folder  string
	Removed int
	Bytes   int64
}

// Purge deletes, in each folder named in rules, the messages older than
// its age. Folder names match the existing folders case-insensitively;
// "INBOX" is the root. A folder that does not exist is skipped.
func Purge(root string, rules map[string]time.Duration, now time.Time) ([]Result, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	dirs, err := folderDirs(root)
	if err != nil {
		return nil, err
	}
	var out []Result
	for name, age := range rules {
		if age <= 0 {
			continue
		}
		dir, ok := dirs[strings.ToLower(name)]
		if !ok {
			continue
		}
		res := Result{Folder: name}
		cutoff := now.Add(-age)
		for _, sub := range []string{"cur", "new"} {
			ents, err := os.ReadDir(filepath.Join(dir, sub))
			if err != nil {
				continue
			}
			for _, e := range ents {
				if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
					continue
				}
				p := filepath.Join(dir, sub, e.Name())
				fi, err := os.Stat(p)
				if err != nil {
					continue
				}
				if !arrived(fi).Before(cutoff) {
					continue
				}
				if err := os.Remove(p); err == nil {
					res.Removed++
					res.Bytes += fi.Size()
				}
			}
		}
		if res.Removed > 0 {
			out = append(out, res)
		}
	}
	return out, nil
}

// arrived is the time a message last arrived where it is.
func arrived(fi os.FileInfo) time.Time {
	t := fi.ModTime()
	if c, ok := ctimeOf(fi); ok && c.After(t) {
		t = c
	}
	return t
}

// folderDirs maps lower-cased folder names to their directories.
func folderDirs(root string) (map[string]string, error) {
	out := map[string]string{"inbox": root}
	ents, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	for _, e := range ents {
		n := e.Name()
		if !e.IsDir() || !strings.HasPrefix(n, ".") || n == "." || n == ".." {
			continue
		}
		out[strings.ToLower(n[1:])] = filepath.Join(root, n)
	}
	return out, nil
}

// ctimeOf reads the change time; tests replace it, since a test cannot
// set a file's change time.
var ctimeOf = changeTime
