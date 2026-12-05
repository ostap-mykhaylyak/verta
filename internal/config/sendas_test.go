package config

import (
	"strings"
	"testing"
)

const sendAsDomain = `name: example.com
users:
  - email: mario@example.com
    maildir: /var/mail/example.com/mario
    send_as: [info, Sales@Example.com, "@example.org"]
  - email: lucia@example.com
    maildir: /var/mail/example.com/lucia
`

func TestSendAs(t *testing.T) {
	cfg, err := Load(write(t, minimal, map[string]string{
		"example.com": sendAsDomain,
		"example.org": "name: example.org\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		user, addr string
		want       bool
	}{
		{"mario@example.com", "mario@example.com", true},  // own address
		{"mario@example.com", "info@example.com", true},   // bare local part
		{"mario@example.com", "SALES@example.com", true},  // case-insensitive
		{"mario@example.com", "anyone@example.org", true}, // whole domain
		{"mario@example.com", "lucia@example.com", false}, // a colleague
		{"mario@example.com", "info@example.net", false},  // not granted
		{"lucia@example.com", "info@example.com", false},  // grants are per user
		{"lucia@example.com", "lucia@example.com", true},  // no send_as: own only
		{"ghost@example.com", "ghost@example.com", true},  // own address always
		{"ghost@example.com", "info@example.com", false},
	}
	for _, c := range cases {
		if got := cfg.MaySendAs(c.user, c.addr); got != c.want {
			t.Errorf("MaySendAs(%s, %s) = %v, want %v", c.user, c.addr, got, c.want)
		}
	}
}

// Sending as a domain this server does not host is spoofing: refused at
// load, not discovered when the destination rejects the mail.
func TestSendAsForeignDomainRefused(t *testing.T) {
	domain := `name: example.com
users:
  - email: mario@example.com
    maildir: /var/mail/example.com/mario
    send_as: [boss@gmail.com]
`
	_, err := Load(write(t, minimal, map[string]string{"example.com": domain}))
	if err == nil || !strings.Contains(err.Error(), "not hosted") {
		t.Fatalf("want a not-hosted error, got %v", err)
	}
}

func TestSendAsSystemUser(t *testing.T) {
	domain := `name: example.com
storage:
  type: system_user
  user: ostap
  send_as: [info]
`
	cfg, err := Load(write(t, minimal, map[string]string{"example.com": domain}))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.MaySendAs("ostap@example.com", "info@example.com") {
		t.Error("the bound account should send as info@")
	}
	if cfg.MaySendAs("ostap@example.com", "other@example.com") {
		t.Error("only the granted address")
	}

	virtual := "name: example.com\nstorage:\n  send_as: [info]\n"
	if _, err := Load(write(t, minimal, map[string]string{"example.com": virtual})); err == nil {
		t.Error("storage.send_as on a virtual domain should be refused")
	}
}
