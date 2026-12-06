package smtp

import (
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ostap-mykhaylyak/verta/internal/maildir"
	"github.com/ostap-mykhaylyak/verta/internal/routing"
	"github.com/ostap-mykhaylyak/verta/internal/storage"
)

type replyLog struct {
	mu    sync.Mutex
	calls []string
}

func (r *replyLog) add(s string) { r.mu.Lock(); r.calls = append(r.calls, s); r.mu.Unlock() }
func (r *replyLog) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

// accountsBackend routes admin@ (with subaddresses) and the
// internal-only list staff@, files tags into existing folders and
// records auto-reply calls.
func accountsBackend(root string, replies *replyLog) func(*Backend) {
	admin := storage.Mailbox{Email: "admin@example.com", Dir: filepath.Join(root, "admin"), UID: -1, GID: -1}
	return func(b *Backend) {
		b.Route = func(email string) (routing.Plan, bool) {
			base, tag, _ := routing.Subaddress(strings.Split(email, "@")[0], "+")
			if email == "admin@example.com" || email == "staff@example.com" || base == "admin" {
				return routing.Plan{Local: []routing.Local{{Mailbox: admin, Tag: tag}}, Found: true}, true
			}
			return routing.Plan{}, false
		}
		b.InternalOnly = func(rcpt string) bool { return rcpt == "staff@example.com" }
		b.PlusFolder = func(mb storage.Mailbox, tag string) (string, bool) {
			return "Orders", tag == "orders"
		}
		b.AutoReply = func(mb storage.Mailbox, rcpt, from string, spam bool, msg []byte) {
			replies.add(mb.Email + " " + rcpt + " " + from)
		}
	}
}

func inboundServer(t *testing.T, mutBackend func(*Backend)) string {
	t.Helper()
	backend := Backend{
		IsLocalDomain: func(d string) bool { return d == "example.com" },
		Store:         storeToMaildir,
		Postmaster:    func() string { return "admin@example.com" },
	}
	mutBackend(&backend)
	srv := New(Settings{Hostname: "mail.example.com", MaxSize: 64 * 1024, MaxRecipients: 5}, backend, 8,
		slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Shutdown(2 * time.Second) })
	return ln.Addr().String()
}

func TestInternalOnlyListRefusedFromOutside(t *testing.T) {
	var replies replyLog
	addr := inboundServer(t, accountsBackend(t.TempDir(), &replies))
	c := dial(t, addr)
	c.expect("220")
	c.send("EHLO remote.org")
	c.expect("250")
	c.send("MAIL FROM:<boss@example.com>") // claiming to be internal changes nothing
	c.expect("250")
	c.send("RCPT TO:<staff@example.com>")
	c.expect("550")
	c.send("RCPT TO:<admin@example.com>")
	c.expect("250")
}

func TestInternalOnlyListFromOwnDomain(t *testing.T) {
	var replies replyLog
	addr, _ := submissionServerWith(t, t.TempDir(), nil, accountsBackend(t.TempDir(), &replies), nil)
	if got := submitTo(t, addr, "staff@example.com", "admin@example.com", "From: <admin@example.com>\r\nSubject: s\r\n\r\nx"); got != "250" {
		t.Errorf("an authenticated user of the domain should reach the list, got %s", got)
	}
}

func TestSubaddressFilesIntoExistingFolder(t *testing.T) {
	root := t.TempDir()
	var replies replyLog
	addr := inboundServer(t, accountsBackend(root, &replies))
	for _, rcpt := range []string{"admin+orders@example.com", "admin+other@example.com"} {
		c := dial(t, addr)
		c.expect("220")
		c.send("EHLO remote.org")
		c.expect("250")
		c.send("MAIL FROM:<anna@remote.org>")
		c.expect("250")
		c.send("RCPT TO:<" + rcpt + ">")
		c.expect("250")
		c.send("DATA")
		c.expect("354")
		c.send("From: <anna@remote.org>\r\nTo: <" + rcpt + ">\r\nSubject: s\r\n\r\nbody\r\n.")
		c.expect("250")
	}
	orders, err := maildir.OpenMailbox(filepath.Join(root, "admin"), "Orders")
	if err != nil {
		t.Fatal(err)
	}
	inbox, _ := maildir.OpenMailbox(filepath.Join(root, "admin"), maildir.Inbox)
	if orders.Count() != 1 || inbox.Count() != 1 {
		t.Errorf("Orders has %d, INBOX %d: want 1 and 1", orders.Count(), inbox.Count())
	}
	// Every stored message is offered to the auto-reply, with the
	// address it was sent to.
	got := replies.all()
	if len(got) != 2 || got[0] != "admin@example.com admin+orders@example.com anna@remote.org" {
		t.Errorf("auto-reply calls %q", got)
	}
}
