package smtp

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

// sendAsServer allows admin@example.com to also send as info@ and
// captures what is enqueued and which domain DKIM signs with.
func sendAsServer(t *testing.T) (addr string, msgs *capture, signed *capture) {
	t.Helper()
	msgs, signed = &capture{}, &capture{}
	addr, _ = submissionServerWith(t, t.TempDir(), nil, func(b *Backend) {
		b.MaySendAs = func(user, a string) bool {
			return user == "admin@example.com" && (a == "info@example.com" || a == "news@example.org")
		}
		b.Enqueue = func(from, rcpt string, data []byte) (string, error) {
			msgs.add(string(data))
			return "q1", nil
		}
		b.Sign = func(domain string, msg []byte) ([]byte, error) {
			signed.add(domain)
			return msg, nil
		}
	}, nil)
	return addr, msgs, signed
}

type capture struct {
	mu   sync.Mutex
	list []string
}

func (c *capture) add(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.list = append(c.list, s)
}

func (c *capture) all() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.list...)
}

// submit authenticates as admin and sends one message; it returns the
// final reply code of the transaction (MAIL FROM's when refused there).
func submit(t *testing.T, addr, mailFrom, message string) string {
	t.Helper()
	return submitTo(t, addr, "friend@remote.org", mailFrom, message)
}

// submitTo is submit to a chosen recipient.
func submitTo(t *testing.T, addr, rcpt, mailFrom, message string) string {
	t.Helper()
	c := dialTLS(t, addr)
	c.expect("220")
	c.send("EHLO client.test")
	c.expect("250")
	c.send("AUTH PLAIN " + authPlainArg("admin@example.com", "pw"))
	c.expect("235")
	c.send("MAIL FROM:<" + mailFrom + ">")
	if r := c.expect(""); !strings.HasPrefix(r, "250") {
		return r[:3]
	}
	c.send("RCPT TO:<" + rcpt + ">")
	c.expect("250")
	c.send("DATA")
	c.expect("354")
	c.send(message + "\r\n.")
	return c.expect("")[:3]
}

func TestSendAsEnvelope(t *testing.T) {
	addr, _, _ := sendAsServer(t)
	if got := submit(t, addr, "info@example.com", "From: <info@example.com>\r\nSubject: s\r\n\r\nx"); got != "250" {
		t.Errorf("a send_as address in MAIL FROM should pass, got %s", got)
	}
	if got := submit(t, addr, "boss@example.com", "From: <boss@example.com>\r\nSubject: s\r\n\r\nx"); got != "553" {
		t.Errorf("an address not granted should be refused at MAIL FROM, got %s", got)
	}
}

// The visible From is checked too: an honest envelope does not license
// a forged From header.
func TestSendAsHeaderFrom(t *testing.T) {
	addr, msgs, _ := sendAsServer(t)
	if got := submit(t, addr, "admin@example.com", "From: Director <boss@example.com>\r\nSubject: s\r\n\r\nx"); got != "550" {
		t.Errorf("a forged From header should be refused, got %s", got)
	}
	if got := submit(t, addr, "admin@example.com", "From: a@example.com, boss@example.com\r\nSubject: s\r\n\r\nx"); got != "550" {
		t.Errorf("every From address must be allowed, got %s", got)
	}
	if got := submit(t, addr, "admin@example.com", "From: Info <INFO@example.com>\r\nSubject: s\r\n\r\nx"); got != "250" {
		t.Errorf("a send_as From header should pass, got %s", got)
	}
	if n := len(msgs.all()); n != 1 {
		t.Errorf("only the allowed message should be queued, got %d", n)
	}
}

// A script that sends no From at all gets the authenticated address.
func TestMissingFromIsAdded(t *testing.T) {
	addr, msgs, _ := sendAsServer(t)
	if got := submit(t, addr, "admin@example.com", "Subject: from cron\r\n\r\nx"); got != "250" {
		t.Fatalf("a message without From should be accepted, got %s", got)
	}
	m := msgs.all()
	if len(m) != 1 || !strings.Contains(m[0], "From: <admin@example.com>\r\n") {
		t.Errorf("the From header should be added:\n%v", m)
	}
}

// DKIM signs with the visible From's domain: that is what DMARC aligns
// against, and send_as may put it in another hosted domain.
func TestDKIMSignsHeaderFromDomain(t *testing.T) {
	addr, _, signed := sendAsServer(t)
	if got := submit(t, addr, "admin@example.com", "From: <news@example.org>\r\nSubject: s\r\n\r\nx"); got != "250" {
		t.Fatalf("got %s", got)
	}
	if s := signed.all(); len(s) != 1 || s[0] != "example.org" {
		t.Errorf("signed with %v, want example.org", s)
	}
}

// The refusal is logged with where it happened.
func TestSenderMismatchLogged(t *testing.T) {
	var buf syncBuffer
	addr, _ := submissionServerLog(t, t.TempDir(), nil, &buf)
	submit(t, addr, "admin@example.com", "From: <boss@example.com>\r\n\r\nx")
	var hit bool
	for _, rec := range buf.records(t) {
		if rec["event"] == "sender_mismatch" && rec["where"] == "header" && rec["claimed"] == "boss@example.com" {
			hit = true
		}
	}
	if !hit {
		t.Errorf("no sender_mismatch line for the header:\n%s", bytes.TrimSpace(buf.b.Bytes()))
	}
}
