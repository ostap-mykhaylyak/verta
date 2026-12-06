package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ostap-mykhaylyak/verta/internal/maildir"
)

// Account is what a login is: its credentials and the settings that
// follow the person rather than the storage. It is embedded in User
// (virtual mailboxes) and in Storage (the bound account of a
// system_user domain), so both are configured with the same keys.
type Account struct {
	// PasswordHash is the account's main password (argon2id or bcrypt,
	// never cleartext). Empty: the main password cannot log in.
	PasswordHash string `yaml:"password_hash,omitempty"`
	// AppPasswords are extra credentials, one per device or program,
	// each revocable on its own and optionally limited to some
	// protocols and to a date.
	AppPasswords []AppPassword `yaml:"app_passwords,omitempty"`
	// SendAs lists the other addresses this account may send as, in the
	// envelope and in the From header: "info@example.com", a bare local
	// part ("info", same domain) or "@example.com" for the whole domain.
	// Only hosted domains. The account's own address is always allowed.
	SendAs Targets `yaml:"send_as,omitempty"`
	// Disabled suspends the account: no login (SMTP, IMAP, POP3) and no
	// sending, but mail keeps arriving. The action to take on a
	// compromised account.
	Disabled bool `yaml:"disabled,omitempty"`
	// Vacation is the out-of-office auto-reply.
	Vacation *Vacation `yaml:"vacation,omitempty"`
	// Retention empties folders automatically: folder name -> maximum
	// age ("30d", "12h"). It overrides the domain's retention per
	// folder; "0" or "off" keeps a folder the domain would purge.
	Retention map[string]string `yaml:"retention,omitempty"`
	// PlusFolders files mail sent to user+tag@ into the folder "tag"
	// when that folder already exists (it is never created from an
	// address, which a stranger chooses).
	PlusFolders bool `yaml:"plus_folders,omitempty"`
	// Share grants other mailboxes of this server access to this one
	// over IMAP, under the Shared namespace.
	Share *Share `yaml:"share,omitempty"`

	// retention is Retention parsed (0 = keep).
	retention map[string]time.Duration
}

// AppPassword is one named credential of an account.
type AppPassword struct {
	// Name identifies the device or program ("phone", "laptop",
	// "wordpress"); it is what the logs report on each login.
	Name string `yaml:"name"`
	// PasswordHash is the credential (argon2id or bcrypt).
	PasswordHash string `yaml:"password_hash"`
	// Protocols limits where it works: smtp, imap, pop3. Empty: all.
	Protocols []string `yaml:"protocols,omitempty"`
	// Expires is the last day it works (YYYY-MM-DD). Empty: never.
	Expires string `yaml:"expires,omitempty"`

	expires time.Time // end of the Expires day, zero = never
}

// Allows reports whether the credential may log in over protocol at
// now (protocol limits and expiry).
func (p AppPassword) Allows(protocol string, now time.Time) bool {
	if !p.expires.IsZero() && !now.Before(p.expires) {
		return false
	}
	if len(p.Protocols) == 0 {
		return true
	}
	for _, x := range p.Protocols {
		if x == protocol {
			return true
		}
	}
	return false
}

// Expired reports whether the credential is past its last day.
func (p AppPassword) Expired(now time.Time) bool {
	return !p.expires.IsZero() && !now.Before(p.expires)
}

// Vacation is an out-of-office reply, sent under the rules of RFC 3834.
type Vacation struct {
	// From and Until bound the absence (YYYY-MM-DD, both inclusive).
	// Empty From: active now; empty Until: until removed.
	From  string `yaml:"from,omitempty"`
	Until string `yaml:"until,omitempty"`
	// Subject of the reply. Empty: "Auto: " and the original subject.
	Subject string `yaml:"subject,omitempty"`
	// Body is the reply text (plain text, UTF-8).
	Body string `yaml:"body"`
	// Days is how long to wait before answering the same sender again
	// (default 7, minimum 1).
	Days int `yaml:"days,omitempty"`

	from, until time.Time // until is the end of the Until day
}

// Active reports whether the absence covers now.
func (v *Vacation) Active(now time.Time) bool {
	if v == nil {
		return false
	}
	if !v.from.IsZero() && now.Before(v.from) {
		return false
	}
	if !v.until.IsZero() && !now.Before(v.until) {
		return false
	}
	return true
}

// Interval is the minimum time between two replies to one sender.
func (v *Vacation) Interval() time.Duration {
	return time.Duration(v.Days) * 24 * time.Hour
}

// Share lists who may open a mailbox besides its owner.
type Share struct {
	// ReadWrite may read, flag, delete, file and append.
	ReadWrite Targets `yaml:"read_write,omitempty"`
	// ReadOnly may only read; even the \Seen flag stays untouched.
	ReadOnly Targets `yaml:"read_only,omitempty"`
}

// Protocols an app password can be limited to.
var appProtocols = map[string]bool{"smtp": true, "imap": true, "pop3": true}

// Account returns the account behind a login address: a virtual user,
// or the bound account of a system_user domain.
func (c *Config) Account(email string) (*Account, bool) {
	email = strings.ToLower(strings.TrimSpace(email))
	for i := range c.Users {
		if c.Users[i].Email == email {
			return &c.Users[i].Account, true
		}
	}
	for i := range c.Domains {
		d := &c.Domains[i]
		if d.Storage.Type == StorageSystemUser && email == strings.ToLower(d.Storage.User)+"@"+d.Name {
			return &d.Storage.Account, true
		}
	}
	return nil, false
}

// accounts lists every account with its address, for validation.
func (c *Config) accounts() (addrs []string, accts []*Account, where []string) {
	for i := range c.Users {
		u := &c.Users[i]
		addrs = append(addrs, u.Email)
		accts = append(accts, &u.Account)
		where = append(where, "user "+u.Email)
	}
	for i := range c.Domains {
		d := &c.Domains[i]
		if d.Storage.Type != StorageSystemUser {
			continue
		}
		addrs = append(addrs, strings.ToLower(d.Storage.User)+"@"+d.Name)
		accts = append(accts, &d.Storage.Account)
		where = append(where, "domain "+d.Name+": storage")
	}
	return
}

// validateAccounts checks and normalizes every account's settings.
func (c *Config) validateAccounts() error {
	if err := c.validateSendAs(); err != nil {
		return err
	}
	addrs, accts, where := c.accounts()
	for i, a := range accts {
		if err := c.validateAccount(addrs[i], a); err != nil {
			return fmt.Errorf("%s: %w", where[i], err)
		}
	}
	return nil
}

func (c *Config) validateAccount(owner string, a *Account) error {
	names := map[string]bool{}
	for i := range a.AppPasswords {
		p := &a.AppPasswords[i]
		p.Name = strings.TrimSpace(p.Name)
		if p.Name == "" {
			return fmt.Errorf("app_passwords[%d]: name is required", i)
		}
		if names[strings.ToLower(p.Name)] {
			return fmt.Errorf("app_passwords: %q appears twice", p.Name)
		}
		names[strings.ToLower(p.Name)] = true
		if !knownHash(p.PasswordHash) {
			return fmt.Errorf("app_passwords %q: password_hash: unknown format (argon2id or bcrypt required, never cleartext)", p.Name)
		}
		for j, proto := range p.Protocols {
			proto = strings.ToLower(strings.TrimSpace(proto))
			if !appProtocols[proto] {
				return fmt.Errorf("app_passwords %q: protocol %q: must be smtp, imap or pop3", p.Name, proto)
			}
			p.Protocols[j] = proto
		}
		if p.Expires != "" {
			d, err := parseDay(p.Expires)
			if err != nil {
				return fmt.Errorf("app_passwords %q: expires: %w", p.Name, err)
			}
			p.expires = d.AddDate(0, 0, 1)
		}
	}

	if v := a.Vacation; v != nil {
		if strings.TrimSpace(v.Body) == "" {
			return fmt.Errorf("vacation: body is required")
		}
		if v.From != "" {
			d, err := parseDay(v.From)
			if err != nil {
				return fmt.Errorf("vacation.from: %w", err)
			}
			v.from = d
		}
		if v.Until != "" {
			d, err := parseDay(v.Until)
			if err != nil {
				return fmt.Errorf("vacation.until: %w", err)
			}
			v.until = d.AddDate(0, 0, 1)
		}
		if !v.from.IsZero() && !v.until.IsZero() && !v.from.Before(v.until) {
			return fmt.Errorf("vacation: until is before from")
		}
		if v.Days == 0 {
			v.Days = 7
		}
		if v.Days < 1 || v.Days > 365 {
			return fmt.Errorf("vacation.days: must be between 1 and 365")
		}
		if strings.ContainsAny(v.Subject, "\r\n") {
			return fmt.Errorf("vacation.subject: must be one line")
		}
	}

	ret, err := parseRetention(a.Retention)
	if err != nil {
		return err
	}
	a.retention = ret

	if s := a.Share; s != nil {
		rw, err := c.normalizeMembers(owner, s.ReadWrite)
		if err != nil {
			return fmt.Errorf("share.read_write: %w", err)
		}
		ro, err := c.normalizeMembers(owner, s.ReadOnly)
		if err != nil {
			return fmt.Errorf("share.read_only: %w", err)
		}
		s.ReadWrite, s.ReadOnly = rw, ro
	}
	return nil
}

// normalizeMembers turns a share list into full addresses of accounts
// on this server (a bare local part is the owner's domain).
func (c *Config) normalizeMembers(owner string, list Targets) (Targets, error) {
	_, ownDomain, _ := strings.Cut(owner, "@")
	var out Targets
	for _, raw := range list {
		a := strings.ToLower(strings.TrimSpace(raw))
		if a == "" {
			continue
		}
		if !strings.Contains(a, "@") {
			a += "@" + ownDomain
		}
		if a == owner {
			continue // the owner always has its own mailbox
		}
		if _, ok := c.Account(a); !ok {
			return nil, fmt.Errorf("%q is not an account on this server", raw)
		}
		out = append(out, a)
	}
	return out, nil
}

// parseDay reads a YYYY-MM-DD date at local midnight.
func parseDay(s string) (time.Time, error) {
	d, err := time.ParseInLocation("2006-01-02", strings.TrimSpace(s), time.Local)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q: want YYYY-MM-DD", s)
	}
	return d, nil
}

// ParseAge reads a retention age: "30d", "12h", "90m"; "0" or "off"
// mean keep (0).
func ParseAge(s string) (time.Duration, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || s == "0" || s == "off" {
		return 0, nil
	}
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days < 1 {
			return 0, fmt.Errorf("%q: want a number of days like 30d", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Hour {
		return 0, fmt.Errorf("%q: want 30d, 12h or more than an hour", s)
	}
	return d, nil
}

// parseRetention parses a folder -> age map. INBOX is accepted in any
// case; other folder names are kept as written.
func parseRetention(in map[string]string) (map[string]time.Duration, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string]time.Duration, len(in))
	for folder, age := range in {
		f := strings.Trim(strings.TrimSpace(folder), ".")
		if f == "" || !ValidFolderName(f) {
			return nil, fmt.Errorf("retention: invalid folder %q", folder)
		}
		if strings.EqualFold(f, "INBOX") {
			f = "INBOX"
		}
		d, err := ParseAge(age)
		if err != nil {
			return nil, fmt.Errorf("retention %s: %w", folder, err)
		}
		out[f] = d
	}
	return out, nil
}

// ValidFolderName reports whether a folder name is safe to turn into a
// directory: no path separators, no "..", no control characters.
func ValidFolderName(f string) bool { return maildir.ValidFolder(f) }

// RetentionFor returns the effective retention of a mailbox: the
// domain's, overridden per folder by the account's. Folders kept
// (age 0) are left out.
func (c *Config) RetentionFor(email string) map[string]time.Duration {
	// Folder names match case-insensitively, as on disk: a mailbox's
	// "trash" overrides the domain's "Trash".
	type rule struct {
		name string
		age  time.Duration
	}
	merged := map[string]rule{}
	if _, dom, ok := strings.Cut(strings.ToLower(email), "@"); ok {
		for _, d := range c.Domains {
			if d.Name == dom {
				for f, age := range d.Retention {
					merged[strings.ToLower(f)] = rule{f, age}
				}
			}
		}
	}
	if a, ok := c.Account(email); ok {
		for f, age := range a.retention {
			merged[strings.ToLower(f)] = rule{f, age}
		}
	}
	out := map[string]time.Duration{}
	for _, r := range merged {
		if r.age > 0 {
			out[r.name] = r.age
		}
	}
	return out
}

// SharedMailbox is a mailbox another account opened to a user.
type SharedMailbox struct {
	// Owner is the mailbox's address.
	Owner string
	// Label is the name it has under the Shared namespace: the owner's
	// local part, or local part and domain when two would collide.
	Label    string
	ReadOnly bool
}

// SharedWith lists the mailboxes shared with user, sorted by label.
func (c *Config) SharedWith(user string) []SharedMailbox {
	user = strings.ToLower(user)
	var out []SharedMailbox
	addrs, accts, _ := c.accounts()
	for i, a := range accts {
		if a.Share == nil {
			continue
		}
		in := func(list Targets) bool {
			for _, m := range list {
				if m == user {
					return true
				}
			}
			return false
		}
		switch {
		case in(a.Share.ReadWrite):
			out = append(out, SharedMailbox{Owner: addrs[i]})
		case in(a.Share.ReadOnly):
			out = append(out, SharedMailbox{Owner: addrs[i], ReadOnly: true})
		}
	}
	count := map[string]int{}
	for _, s := range out {
		local, _, _ := strings.Cut(s.Owner, "@")
		count[local]++
	}
	for i := range out {
		local, domain, _ := strings.Cut(out[i].Owner, "@")
		out[i].Label = strings.ReplaceAll(local, ".", "_")
		if count[local] > 1 {
			out[i].Label += "@" + strings.ReplaceAll(domain, ".", "_")
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

// SharedMembers lists who can open a mailbox besides its owner.
func (c *Config) SharedMembers(owner string) (readWrite, readOnly []string) {
	if a, ok := c.Account(owner); ok && a.Share != nil {
		return a.Share.ReadWrite, a.Share.ReadOnly
	}
	return nil, nil
}

// AccountAddresses lists every login address: the virtual users, then
// the bound accounts of system_user domains.
func (c *Config) AccountAddresses() []string {
	addrs, _, _ := c.accounts()
	return addrs
}
