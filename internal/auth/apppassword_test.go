package auth

import (
	"errors"
	"testing"
	"time"
)

func accounts(t *testing.T) *Authenticator {
	t.Helper()
	main, err := HashArgon2id("main-password")
	if err != nil {
		t.Fatal(err)
	}
	phone, _ := HashArgon2id("phone-password")
	old, _ := HashArgon2id("old-password")
	a := NewAccounts(func(email, protocol string) (Account, bool) {
		switch email {
		case "mario@example.com":
			return Account{Hash: main, Apps: []App{
				{Name: "phone", Hash: phone, Allowed: protocol == "imap"},
				{Name: "old", Hash: old, Allowed: true, Expired: true},
			}}, true
		case "lucia@example.com":
			return Account{Hash: main, Disabled: true}, true
		case "info@example.com":
			return Account{}, true // shared mailbox: no password at all
		}
		return Account{}, false
	}, 3, time.Minute)
	a.sleep = func(time.Duration) {}
	return a
}

func TestAppPasswords(t *testing.T) {
	a := accounts(t)
	if cred, err := a.Login("mario@example.com", "main-password", "1.2.3.4", "smtp"); err != nil || cred != "" {
		t.Errorf("main password: %q, %v", cred, err)
	}
	if cred, err := a.Login("mario@example.com", "phone-password", "1.2.3.4", "imap"); err != nil || cred != "phone" {
		t.Errorf("phone on imap: %q, %v", cred, err)
	}
	if cred, err := a.Login("mario@example.com", "phone-password", "1.2.3.4", "smtp"); !errors.Is(err, ErrProtocol) || cred != "phone" {
		t.Errorf("phone on smtp: %q, %v, want ErrProtocol", cred, err)
	}
	if _, err := a.Login("mario@example.com", "old-password", "1.2.3.4", "imap"); !errors.Is(err, ErrExpired) {
		t.Errorf("expired password: %v", err)
	}
	if _, err := a.Login("lucia@example.com", "main-password", "1.2.3.4", "imap"); !errors.Is(err, ErrDisabled) {
		t.Errorf("disabled account: %v", err)
	}
	if _, err := a.Login("info@example.com", "", "1.2.3.4", "imap"); !errors.Is(err, ErrInvalid) {
		t.Errorf("an account without password logged in: %v", err)
	}
}

// A right password refused for policy (protocol, expiry, suspension)
// is not a brute force attempt: it never locks the account.
func TestPolicyRefusalsDoNotLockOut(t *testing.T) {
	a := accounts(t)
	for i := 0; i < 10; i++ {
		a.Login("mario@example.com", "phone-password", "1.2.3.4", "pop3")
	}
	if _, err := a.Login("mario@example.com", "main-password", "1.2.3.4", "smtp"); err != nil {
		t.Errorf("the account was locked by policy refusals: %v", err)
	}
}

func TestRandomPassword(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		p, err := RandomPassword()
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != 23 || seen[p] {
			t.Fatalf("bad or repeated password %q", p)
		}
		seen[p] = true
	}
}
