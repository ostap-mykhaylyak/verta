package queue

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ostap-mykhaylyak/verta/internal/maildir"
	"github.com/ostap-mykhaylyak/verta/internal/routing"
	"github.com/ostap-mykhaylyak/verta/internal/smtp"
	"github.com/ostap-mykhaylyak/verta/internal/storage"
)

// TestTransportDeliversToRealServer runs the full outbound path:
// queue -> scheduler -> SMTPTransport -> a real inbound SMTP server
// -> Maildir.
func TestTransportDeliversToRealServer(t *testing.T) {
	root := t.TempDir()

	// Destination: an inbound verta server for remote.org.
	backend := smtp.Backend{
		IsLocalDomain: func(d string) bool { return d == "remote.org" },
		Route: func(email string) (routing.Plan, bool) {
			if email == "friend@remote.org" {
				mb := storage.Mailbox{Email: email, Dir: filepath.Join(root, "friend"), UID: -1, GID: -1}
				return routing.Plan{Local: []routing.Local{{Mailbox: mb}}, Found: true}, true
			}
			return routing.Plan{}, false
		},
		Store: func(mb storage.Mailbox, from, folder string, seen, flagged bool, msg []byte) error {
			_, err := maildir.Deliver(mb.Dir, msg, mb.UID, mb.GID)
			return err
		},
		Postmaster: func() string { return "" },
	}
	srv := smtp.New(smtp.Settings{
		Hostname: "mx.remote.org", MaxSize: 1 << 20, MaxRecipients: 10,
	}, backend, 4, quietLog())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Shutdown(2 * time.Second) })
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	// Origin: queue + scheduler + real SMTP transport, MX overridden
	// to the test listener.
	q, _ := Open(t.TempDir())
	q.Enqueue("sender@here.it", "friend@remote.org",
		[]byte("Subject: via queue\r\n\r\nconsegnata\r\n"))
	tr := &SMTPTransport{
		Hostname: "mail.here.it",
		Port:     atoi(port),
		LookupMX: func(domain string) ([]string, error) { return []string{"127.0.0.1"}, nil },
		Timeout:  5 * time.Second,
	}
	s := NewScheduler(q, tr, func(e *Envelope, r string) { t.Errorf("unexpected bounce: %s", r) }, 3, quietLog())
	var dlog bytes.Buffer
	s.SetDeliveryLog(slog.New(slog.NewJSONHandler(&dlog, nil)))
	s.Process(time.Now())

	if q.Size() != 0 {
		t.Fatal("envelope should be delivered and removed")
	}
	// The delivery log must carry the destination's own acceptance,
	// not just "delivered".
	rec := lastRecord(t, &dlog)
	if rec["event"] != "message_out" || rec["rcpt"] != "friend@remote.org" ||
		rec["mx"] != "127.0.0.1" || rec["mx_ip"] != "127.0.0.1" {
		t.Errorf("unexpected delivery record: %v", rec)
	}
	if rec["reply_code"] != float64(250) || !strings.Contains(rec["reply"].(string), "accepted for delivery") {
		t.Errorf("delivery record should carry the remote 250 reply: %v", rec)
	}
	ents, err := os.ReadDir(filepath.Join(root, "friend", "new"))
	if err != nil || len(ents) != 1 {
		t.Fatalf("message not delivered: %v (%v)", ents, err)
	}
	msg, _ := os.ReadFile(filepath.Join(root, "friend", "new", ents[0].Name()))
	if !strings.Contains(string(msg), "consegnata") {
		t.Errorf("body lost:\n%s", msg)
	}
}

// When a Source is configured, the transport announces that source's
// EHLO name and binds its local IP. The destination records the EHLO in
// its Received header, which is what we assert.
func TestTransportUsesEgressSource(t *testing.T) {
	root := t.TempDir()
	backend := smtp.Backend{
		IsLocalDomain: func(d string) bool { return d == "remote.org" },
		Route: func(email string) (routing.Plan, bool) {
			mb := storage.Mailbox{Email: email, Dir: filepath.Join(root, "friend"), UID: -1, GID: -1}
			return routing.Plan{Local: []routing.Local{{Mailbox: mb}}, Found: true}, true
		},
		Store: func(mb storage.Mailbox, from, folder string, seen, flagged bool, msg []byte) error {
			_, err := maildir.Deliver(mb.Dir, msg, mb.UID, mb.GID)
			return err
		},
		Postmaster: func() string { return "" },
	}
	srv := smtp.New(smtp.Settings{Hostname: "mx.remote.org", MaxSize: 1 << 20, MaxRecipients: 10},
		backend, 4, quietLog())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Shutdown(2 * time.Second) })
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	q, _ := Open(t.TempDir())
	q.Enqueue("sender@here.it", "friend@remote.org", []byte("Subject: s\r\n\r\nx\r\n"))
	tr := &SMTPTransport{
		Hostname: "default.here.it",
		Port:     atoi(port),
		LookupMX: func(string) ([]string, error) { return []string{"127.0.0.1"}, nil },
		Timeout:  5 * time.Second,
	}
	s := NewScheduler(q, tr, func(e *Envelope, r string) { t.Errorf("unexpected bounce: %s", r) }, 3, quietLog())
	s.SetEgress(func(from, dest string) (bind, helo string) {
		return "127.0.0.1", "mail7.here.it" // bind loopback, custom EHLO
	})
	s.Process(time.Now())

	ents, err := os.ReadDir(filepath.Join(root, "friend", "new"))
	if err != nil || len(ents) != 1 {
		t.Fatalf("message not delivered: %v (%v)", ents, err)
	}
	msg, _ := os.ReadFile(filepath.Join(root, "friend", "new", ents[0].Name()))
	if !strings.Contains(string(msg), "from mail7.here.it") {
		t.Errorf("Received should carry the source EHLO name:\n%s", msg)
	}
}

// TestTransportPermanentFromServer maps a 550 from the remote server
// to a PermanentError (bounce, no retry).
func TestTransportPermanentFromServer(t *testing.T) {
	backend := smtp.Backend{
		IsLocalDomain: func(d string) bool { return d == "remote.org" },
		Route:         func(string) (routing.Plan, bool) { return routing.Plan{}, false },
		Store:         func(storage.Mailbox, string, string, bool, bool, []byte) error { return nil },
		Postmaster:    func() string { return "" },
	}
	srv := smtp.New(smtp.Settings{
		Hostname: "mx.remote.org", MaxSize: 1 << 20, MaxRecipients: 10,
	}, backend, 4, quietLog())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Shutdown(2 * time.Second) })
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	q, _ := Open(t.TempDir())
	q.Enqueue("sender@here.it", "ghost@remote.org", []byte("m"))
	tr := &SMTPTransport{
		Hostname: "mail.here.it",
		Port:     atoi(port),
		LookupMX: func(string) ([]string, error) { return []string{"127.0.0.1"}, nil },
		Timeout:  5 * time.Second,
	}
	bounced := false
	s := NewScheduler(q, tr, func(e *Envelope, r string) {
		bounced = true
		if !strings.Contains(r, "550") {
			t.Errorf("reason should carry the 550: %q", r)
		}
	}, 3, quietLog())
	var dlog bytes.Buffer
	s.SetDeliveryLog(slog.New(slog.NewJSONHandler(&dlog, nil)))
	s.Process(time.Now())

	if !bounced {
		t.Fatal("want immediate bounce on 550")
	}
	rec := lastRecord(t, &dlog)
	if rec["event"] != "bounce" || rec["reply_code"] != float64(550) || rec["reply"] == "" {
		t.Errorf("bounce record should carry the remote 550 reply: %v", rec)
	}
	if q.Size() != 0 {
		t.Error("bounced envelope must be removed")
	}
}

// lastRecord decodes the last JSON line written to buf.
func lastRecord(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &rec); err != nil {
		t.Fatalf("delivery log line is not JSON: %v\n%s", err, buf)
	}
	return rec
}

func quietLog() *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
