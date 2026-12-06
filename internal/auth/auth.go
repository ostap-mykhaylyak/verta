package auth

import (
	"errors"
	"strings"
	"time"
)

// Sentinel errors for the SMTP layer to map onto reply codes.
var (
	// ErrInvalid means the credentials are wrong.
	ErrInvalid = errors.New("invalid credentials")
	// ErrLocked means the account or source IP is temporarily locked
	// out after too many failures.
	ErrLocked = errors.New("temporarily locked")
	// ErrDisabled means the password is right but the account is
	// suspended (disabled: true).
	ErrDisabled = errors.New("account disabled")
	// ErrExpired means an app password matched after its last day.
	ErrExpired = errors.New("app password expired")
	// ErrProtocol means an app password matched but is not allowed on
	// this protocol.
	ErrProtocol = errors.New("app password not allowed for this protocol")
)

// Account is what a login is checked against: the main password, the
// app passwords, and whether the account is suspended.
type Account struct {
	// Hash is the main password hash ("" = the main password cannot
	// log in).
	Hash string
	Apps []App
	// Disabled suspends the account even with the right password.
	Disabled bool
}

// App is one app password, already evaluated for the protocol and the
// time of the login.
type App struct {
	Name    string
	Hash    string
	Allowed bool // permitted on this protocol
	Expired bool // past its last day
}

// dummyHash keeps the timing of "unknown user" close to the timing of
// "wrong password" so the two cannot be told apart.
const dummyHash = "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$q1YkYWjm9jT8sMuqXt8zGJfhY8QhpUKGYs1hK2fBTnM"

// Authenticator verifies credentials against the configured password
// hashes, guarded against brute force. It survives config reloads:
// lookup reads the current configuration on every call, the failure
// state persists.
type Authenticator struct {
	// Lookup returns the account behind an address, its app passwords
	// evaluated for protocol.
	Lookup func(email, protocol string) (Account, bool)
	guard  *Guard
	sleep  func(time.Duration) // injectable for tests
}

// New builds an Authenticator over plain password hashes, with brute
// force protection.
func New(lookup func(string) (string, bool), maxFailures int, lockout time.Duration) *Authenticator {
	return NewAccounts(func(email, _ string) (Account, bool) {
		h, ok := lookup(email)
		return Account{Hash: h}, ok
	}, maxFailures, lockout)
}

// NewAccounts builds an Authenticator over full accounts (main
// password, app passwords, suspension), with brute force protection.
func NewAccounts(lookup func(email, protocol string) (Account, bool), maxFailures int, lockout time.Duration) *Authenticator {
	return &Authenticator{
		Lookup: lookup,
		guard:  NewGuard(maxFailures, lockout),
		sleep:  time.Sleep,
	}
}

// Verify checks email/password from ip, whatever the protocol.
func (a *Authenticator) Verify(email, password, ip string) error {
	_, err := a.Login(email, password, ip, "")
	return err
}

// Login checks email/password from ip for protocol and returns the name
// of the app password that matched ("" for the main password). On a
// wrong password it applies the progressive delay before returning, so
// callers just map the error to a reply code. A right password on a
// suspended account, or an app password used outside its protocols or
// after its last day, is refused with its own error but does not count
// as a brute force failure.
func (a *Authenticator) Login(email, password, ip, protocol string) (credential string, err error) {
	email = strings.ToLower(strings.TrimSpace(email))
	userKey, ipKey := "u:"+email, "ip:"+ip

	if a.guard.Blocked(userKey) || a.guard.Blocked(ipKey) {
		return "", ErrLocked
	}

	acct, ok := a.Lookup(email, protocol)
	var app *App
	matched := false
	if !ok {
		VerifyPassword(dummyHash, password) // burn comparable time for unknown users
	} else {
		if acct.Hash != "" && VerifyPassword(acct.Hash, password) {
			matched = true
		}
		for i := range acct.Apps {
			if matched {
				break
			}
			if VerifyPassword(acct.Apps[i].Hash, password) {
				matched, app = true, &acct.Apps[i]
			}
		}
		if acct.Hash == "" && len(acct.Apps) == 0 {
			VerifyPassword(dummyHash, password)
		}
	}
	if !matched {
		d1 := a.guard.Fail(userKey)
		d2 := a.guard.Fail(ipKey)
		if d2 > d1 {
			d1 = d2
		}
		a.sleep(d1)
		return "", ErrInvalid
	}
	a.guard.Success(userKey)
	a.guard.Success(ipKey)
	if app != nil {
		credential = app.Name
	}
	switch {
	case acct.Disabled:
		return credential, ErrDisabled
	case app != nil && app.Expired:
		return credential, ErrExpired
	case app != nil && !app.Allowed:
		return credential, ErrProtocol
	}
	return credential, nil
}
