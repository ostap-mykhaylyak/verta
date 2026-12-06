package retention

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func put(t *testing.T, dir, name string, age time.Duration) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("Subject: x\r\n\r\nbody\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	when := time.Now().Add(-age)
	if err := os.Chtimes(p, when, when); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPurgeOldMessagesOnly(t *testing.T) {
	root := t.TempDir()
	day := 24 * time.Hour
	oldSpam := put(t, filepath.Join(root, ".Spam", "cur"), "1.a:2,S", 40*day)
	newSpam := put(t, filepath.Join(root, ".Spam", "new"), "2.b", 2*day)
	oldTrash := put(t, filepath.Join(root, ".Trash", "cur"), "3.c:2,", 10*day)
	oldInbox := put(t, filepath.Join(root, "cur"), "4.d:2,S", 400*day)

	// The files were just written, so their real change time is now:
	// stand in an old one, as for mail that arrived long ago.
	ctimeOf = func(fi os.FileInfo) (time.Time, bool) { return fi.ModTime(), true }
	t.Cleanup(func() { ctimeOf = changeTime })

	res, err := Purge(root, map[string]time.Duration{"spam": 30 * day, "Trash": 7 * day, "Archive": day}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	gone := func(p string) bool { _, err := os.Stat(p); return os.IsNotExist(err) }
	if !gone(oldSpam) || !gone(oldTrash) {
		t.Errorf("old messages kept: %v", res)
	}
	if gone(newSpam) {
		t.Error("a recent message was removed")
	}
	if gone(oldInbox) {
		t.Error("INBOX was purged without a rule")
	}
	if len(res) != 2 {
		t.Errorf("results %+v, want Spam and Trash", res)
	}
}

// A message moved into Trash today is kept for the whole period even if
// it arrived long ago: the change time of the rename counts.
func TestRecentlyMovedIsKept(t *testing.T) {
	root := t.TempDir()
	p := put(t, filepath.Join(root, ".Trash", "cur"), "5.e:2,S", 100*24*time.Hour)
	moved := time.Now()
	ctimeOf = func(os.FileInfo) (time.Time, bool) { return moved, true }
	t.Cleanup(func() { ctimeOf = changeTime })
	if _, err := Purge(root, map[string]time.Duration{"Trash": 30 * 24 * time.Hour}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Error("a message trashed today was removed")
	}
}
