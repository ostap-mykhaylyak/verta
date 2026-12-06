package vacation

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func msg(headers string) []byte {
	return []byte(headers + "Subject: Preventivo\r\nMessage-ID: <abc@remote.org>\r\n\r\nciao\r\n")
}

func TestCheckRFC3834(t *testing.T) {
	base := Message{
		Mailbox:      "mario@example.com",
		Addresses:    []string{"mario@example.com", "info@example.com"},
		EnvelopeFrom: "anna@remote.org",
	}
	cases := []struct {
		name    string
		from    string
		headers string
		spam    bool
		want    string
	}{
		{"plain mail to the mailbox", "", "To: Mario <mario@example.com>\r\n", false, ""},
		{"through an alias in Cc", "", "To: x@other.org\r\nCc: info@example.com\r\n", false, ""},
		{"bounce", "-", "To: mario@example.com\r\n", false, SkipNullSender},
		{"mailer daemon", "MAILER-DAEMON@remote.org", "To: mario@example.com\r\n", false, SkipRobot},
		{"list owner", "owner-news@remote.org", "To: mario@example.com\r\n", false, SkipRobot},
		{"noreply", "no-reply@shop.example", "To: mario@example.com\r\n", false, SkipRobot},
		{"self", "mario@example.com", "To: mario@example.com\r\n", false, SkipSelf},
		{"auto-replied", "", "To: mario@example.com\r\nAuto-Submitted: auto-replied\r\n", false, SkipAuto},
		{"auto-submitted no", "", "To: mario@example.com\r\nAuto-Submitted: no\r\n", false, ""},
		{"list-id", "", "To: mario@example.com\r\nList-Id: <news.remote.org>\r\n", false, SkipList},
		{"precedence bulk", "", "To: mario@example.com\r\nPrecedence: bulk\r\n", false, SkipList},
		{"spam", "", "To: mario@example.com\r\n", true, SkipSpam},
		{"bcc", "", "To: someone@remote.org\r\n", false, SkipNotNamed},
	}
	for _, c := range cases {
		m := base
		switch c.from {
		case "":
		case "-":
			m.EnvelopeFrom = ""
		default:
			m.EnvelopeFrom = c.from
		}
		m.Spam = c.spam
		m.Raw = msg(c.headers)
		if got := Check(m); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestBuildReply(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	out := string(Build("mail.example.com", Reply{
		From: "mario@example.com", To: "anna@remote.org", Body: "Rientro il 7 gennaio.\nGrazie.",
	}, msg("To: mario@example.com\r\n"), now))
	for _, want := range []string{
		"From: <mario@example.com>\r\n",
		"To: <anna@remote.org>\r\n",
		"Subject: Auto: Preventivo\r\n",
		"In-Reply-To: <abc@remote.org>\r\n",
		"References: <abc@remote.org>\r\n",
		"Auto-Submitted: auto-replied\r\n",
		"Content-Type: text/plain; charset=utf-8\r\n",
		"Rientro il 7 gennaio.\r\nGrazie.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("reply lacks %q:\n%s", want, out)
		}
	}
	// An accented subject is encoded, never sent raw.
	out = string(Build("mail.example.com", Reply{From: "a@example.com", To: "b@remote.org",
		Subject: "Fuori sede, rientro lunedì", Body: "x"}, msg(""), now))
	if !strings.Contains(out, "Subject: =?utf-8?q?") {
		t.Errorf("subject not encoded:\n%s", out)
	}
}

func TestTrackerOncePerInterval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vacation.json")
	tr, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	week := 7 * 24 * time.Hour
	if !tr.Claim("mario@example.com", "anna@remote.org", week, now) {
		t.Fatal("the first message should get a reply")
	}
	if tr.Claim("mario@example.com", "ANNA@remote.org", week, now.Add(time.Hour)) {
		t.Fatal("the same sender should not get a second reply within the interval")
	}
	if !tr.Claim("mario@example.com", "bruno@remote.org", week, now) {
		t.Fatal("another sender should get a reply")
	}
	if err := tr.Save(); err != nil {
		t.Fatal(err)
	}
	// The memory survives a restart.
	tr2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if tr2.Claim("mario@example.com", "anna@remote.org", week, now.Add(2*time.Hour)) {
		t.Fatal("a restart should not reset the interval")
	}
	if !tr2.Claim("mario@example.com", "anna@remote.org", week, now.Add(week+time.Minute)) {
		t.Fatal("after the interval the sender should get a reply again")
	}
	tr2.Prune(time.Hour, now.Add(30*24*time.Hour))
	if len(tr2.sent) != 0 {
		t.Errorf("prune left %v", tr2.sent)
	}
}
