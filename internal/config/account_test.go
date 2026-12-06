package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const hashA = "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$q1YkYWjm9jT8sMuqXt8zGJfhY8QhpUKGYs1hK2fBTnM"

const accountDomain = `name: example.com
retention:
  Spam: 30d
  Trash: 30d
internal_only: [Staff]
aliases:
  staff: [mario, lucia]
users:
  - email: mario@example.com
    maildir: /var/mail/example.com/mario
    password_hash: "` + hashA + `"
    app_passwords:
      - name: phone
        password_hash: "` + hashA + `"
        protocols: [IMAP, smtp]
        expires: 2026-06-30
      - name: laptop
        password_hash: "` + hashA + `"
    retention: {trash: 7d, Spam: off}
    vacation:
      from: 2026-12-22
      until: 2027-01-06
      body: Rientro il 7 gennaio.
  - email: lucia@example.com
    maildir: /var/mail/example.com/lucia
    disabled: true
  - email: info@example.com
    maildir: /var/mail/example.com/info
    share:
      read_write: [mario]
      read_only: [lucia@example.com]
`

func TestAccountSettings(t *testing.T) {
	cfg, err := Load(write(t, minimal, map[string]string{"example.com": accountDomain}))
	if err != nil {
		t.Fatal(err)
	}
	mario, ok := cfg.Account("Mario@Example.com")
	if !ok {
		t.Fatal("mario not found")
	}
	day := func(s string) time.Time {
		d, _ := time.ParseInLocation("2006-01-02 15:04", s, time.Local)
		return d
	}

	phone := mario.AppPasswords[0]
	if !phone.Allows("imap", day("2026-06-30 23:59")) {
		t.Error("the phone password should work on IMAP until the end of its last day")
	}
	if phone.Allows("pop3", day("2026-06-01 10:00")) {
		t.Error("the phone password is not allowed on POP3")
	}
	if !phone.Expired(day("2026-07-01 00:00")) {
		t.Error("the phone password should expire after its last day")
	}
	if !mario.AppPasswords[1].Allows("pop3", day("2030-01-01 00:00")) {
		t.Error("a password without limits works everywhere, forever")
	}

	v := mario.Vacation
	for when, want := range map[string]bool{
		"2026-12-21 23:59": false, "2026-12-22 00:00": true,
		"2027-01-06 23:00": true, "2027-01-07 00:00": false,
	} {
		if got := v.Active(day(when)); got != want {
			t.Errorf("vacation active at %s = %v, want %v", when, got, want)
		}
	}
	if v.Days != 7 {
		t.Errorf("default interval %d days, want 7", v.Days)
	}

	ret := cfg.RetentionFor("mario@example.com")
	if ret["trash"] != 7*24*time.Hour || len(ret) != 1 {
		t.Errorf("mario's retention %v: want only Trash 7d (Spam turned off)", ret)
	}
	if got := cfg.RetentionFor("lucia@example.com"); got["Spam"] != 30*24*time.Hour || got["Trash"] != 30*24*time.Hour {
		t.Errorf("lucia gets the domain retention, got %v", got)
	}

	if lucia, _ := cfg.Account("lucia@example.com"); !lucia.Disabled {
		t.Error("lucia should be disabled")
	}
	if !cfg.Domains[0].InternalOnly["staff"] {
		t.Error("internal_only is matched case-insensitively")
	}

	shares := cfg.SharedWith("mario@example.com")
	if len(shares) != 1 || shares[0].Owner != "info@example.com" || shares[0].Label != "info" || shares[0].ReadOnly {
		t.Errorf("mario's shares %+v", shares)
	}
	if s := cfg.SharedWith("lucia@example.com"); len(s) != 1 || !s[0].ReadOnly {
		t.Errorf("lucia's shares %+v", s)
	}
	rw, ro := cfg.SharedMembers("info@example.com")
	if len(rw) != 1 || len(ro) != 1 {
		t.Errorf("members rw=%v ro=%v", rw, ro)
	}
}

func TestAccountSettingsRefused(t *testing.T) {
	cases := map[string]string{
		"cleartext app password": `
    app_passwords: [{name: x, password_hash: secret}]`,
		"unknown protocol": `
    app_passwords: [{name: x, password_hash: "` + hashA + `", protocols: [http]}]`,
		"duplicate app password": `
    app_passwords: [{name: x, password_hash: "` + hashA + `"}, {name: X, password_hash: "` + hashA + `"}]`,
		"vacation without body": `
    vacation: {from: 2026-12-22}`,
		"vacation backwards": `
    vacation: {from: 2026-12-22, until: 2026-12-01, body: x}`,
		"bad date": `
    vacation: {from: 22/12/2026, body: x}`,
		"share with a stranger": `
    share: {read_only: [someone@gmail.com]}`,
		"retention escaping the maildir": `
    retention: {"../../etc": 1d}`,
		"retention too short": `
    retention: {Spam: 5m}`,
	}
	for name, extra := range cases {
		domain := "name: example.com\nusers:\n  - email: mario@example.com\n    maildir: /var/mail/m" + extra + "\n"
		if _, err := Load(write(t, minimal, map[string]string{"example.com": domain})); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A candidate domain file is checked with the whole configuration, and
// a broken one is an error, not the warning that would drop the domain.
func TestCheckDomainFile(t *testing.T) {
	cfgPath := write(t, minimal, map[string]string{"example.com": "name: example.com\n"})
	if _, err := CheckDomainFile(cfgPath, "example.com.yaml", []byte("name: example.com\nusers: [{email: a@example.com, maildir: /m}]\n")); err != nil {
		t.Errorf("a valid change was refused: %v", err)
	}
	if _, err := CheckDomainFile(cfgPath, "example.com.yaml", []byte("name: example.com\nusers: [{email: a@example.com}]\n")); err == nil {
		t.Error("a mailbox without maildir was accepted")
	}
	if _, err := CheckDomainFile(cfgPath, "example.com.yaml", []byte("name: [broken\n")); err == nil {
		t.Error("a YAML error was accepted")
	}
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(cfgPath), "domains", "example.com.yaml"))
	if strings.Contains(string(b), "users") {
		t.Error("CheckDomainFile wrote the file")
	}
}

func TestRecipientDelimiter(t *testing.T) {
	cfg, err := Load(write(t, minimal, nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SMTP.Delimiter() != "+" {
		t.Errorf("default delimiter %q", cfg.SMTP.Delimiter())
	}
	off := strings.Replace(minimal, "server:", "smtp:\n  recipient_delimiter: \"\"\nserver:", 1)
	if cfg, err = Load(write(t, off, nil)); err != nil || cfg.SMTP.Delimiter() != "" {
		t.Errorf("empty delimiter: %q, %v", cfg.SMTP.Delimiter(), err)
	}
	bad := strings.Replace(minimal, "server:", "smtp:\n  recipient_delimiter: \"@\"\nserver:", 1)
	if _, err := Load(write(t, bad, nil)); err == nil {
		t.Error("@ accepted as a delimiter")
	}
}
