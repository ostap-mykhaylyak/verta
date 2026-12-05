package maildir

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Several sessions on one mailbox (a phone and a desktop, two IMAP
// connections, an APPEND racing a SELECT) refresh it while mail keeps
// arriving, some of it with an older timestamp (IMAP APPEND keeps the
// client's internal date). Every UID a session ever reported must stay
// bound to the same message, and no UID may be handed out twice:
// otherwise a client's cache shows one message's flags or body under
// another.
func TestConcurrentRefreshKeepsUIDsConsistent(t *testing.T) {
	root := t.TempDir()
	if _, err := OpenMailbox(root, Inbox); err != nil {
		t.Fatal(err)
	}

	// A fixed amount of mail: the work stays bounded on a slow runner
	// under -race (an open-ended delivery loop grew the mailbox until
	// every Refresh crawled and the test timed out).
	const sessions, messages = 8, 300
	var (
		mu    sync.Mutex
		seen  = map[string]uint32{} // base name -> UID reported
		byUID = map[uint32]string{}
		fails []string
	)
	record := func(mb *Mailbox) {
		mu.Lock()
		defer mu.Unlock()
		for _, m := range mb.Messages() {
			base := BaseName(m.Name)
			if u, ok := seen[base]; ok && u != m.UID {
				fails = append(fails, fmt.Sprintf("%s was UID %d, now %d", base, u, m.UID))
			}
			if b, ok := byUID[m.UID]; ok && b != base {
				fails = append(fails, fmt.Sprintf("UID %d given to %s and %s", m.UID, b, base))
			}
			seen[base] = m.UID
			byUID[m.UID] = base
		}
	}

	delivered := make(chan struct{})
	go func() { // incoming mail, every other one back-dated
		defer close(delivered)
		old := time.Now().Add(-time.Hour)
		for i := 0; i < messages; i++ {
			p, err := Deliver(root, []byte("Subject: m\r\n\r\nbody"), -1, -1)
			if err != nil {
				t.Error(err)
				return
			}
			if i%2 == 1 {
				os.Chtimes(p, old, old)
			}
		}
	}()

	var wg sync.WaitGroup
	for s := 0; s < sessions; s++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mb, err := OpenMailbox(root, Inbox)
			if err != nil {
				t.Error(err)
				return
			}
			// Refresh while mail arrives, then once more after the last
			// delivery.
			for last := false; ; {
				select {
				case <-delivered:
					last = true
				default:
				}
				if err := mb.Refresh(); err != nil {
					t.Error(err)
					return
				}
				record(mb)
				if last {
					return
				}
			}
		}()
	}
	wg.Wait()

	final, err := OpenMailbox(root, Inbox)
	if err != nil {
		t.Fatal(err)
	}
	record(final)
	for _, m := range final.Messages() {
		if m.UID >= final.UIDNext() {
			fails = append(fails, fmt.Sprintf("UID %d not below UIDNEXT %d", m.UID, final.UIDNext()))
		}
	}
	if len(fails) > 0 {
		max := len(fails)
		if max > 10 {
			max = 10
		}
		t.Fatalf("%d inconsistencies, first ones:\n%v", len(fails), fails[:max])
	}
	if left, _ := filepath.Glob(filepath.Join(root, uidListFile+".tmp*")); len(left) > 0 {
		t.Errorf("temporary UID list files left behind: %v", left)
	}
}
