// Package domainedit changes accounts in the domain files on behalf of
// the admin API, safely:
//
//   - the file is edited as a YAML tree, so the comments and the order
//     of everything not touched survive (the indentation is
//     normalized to two spaces);
//   - the result is checked with the whole configuration before
//     anything is written (config.CheckDomainFile), so a change can
//     never take a domain offline or break the next reload;
//   - the file is replaced atomically, keeping its permissions, and the
//     daemon reloads;
//   - edits are serialized: two API calls never interleave.
package domainedit

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/ostap-mykhaylyak/verta/internal/config"
	"gopkg.in/yaml.v3"
)

// Errors the API maps onto status codes.
var (
	ErrNotFound = errors.New("no such account")
	ErrExists   = errors.New("address already in use")
	ErrInvalid  = errors.New("the change would make the configuration invalid")
)

// Editor applies account changes to the domain files.
type Editor struct {
	// CfgPath is the main configuration file.
	CfgPath string
	// Config returns the running configuration.
	Config func() *config.Config
	// Reload makes the daemon read the files again.
	Reload func() error

	mu sync.Mutex
}

// Account is a handle on one account's mapping in a domain file.
type Account struct {
	// Node is the mapping holding the account's keys (a users entry,
	// or the storage block of a system_user domain).
	Node *yaml.Node
	// Bound is true for the storage account of a system_user domain.
	Bound bool
}

// Get returns a key's value node, nil when absent.
func (a Account) Get(key string) *yaml.Node { return mapGet(a.Node, key) }

// Set replaces or adds a key.
func (a Account) Set(key string, v *yaml.Node) { mapSet(a.Node, key, v) }

// Delete removes a key, reporting whether it was there.
func (a Account) Delete(key string) bool { return mapDel(a.Node, key) }

// Update finds email's account and lets fn change it, then checks,
// writes and reloads.
func (e *Editor) Update(email string, fn func(Account) error) error {
	return e.edit(email, func(root *yaml.Node, local string) error {
		acct, ok := findAccount(root, email, local)
		if !ok {
			return ErrNotFound
		}
		return fn(acct)
	})
}

// Create adds a virtual mailbox to its domain's file.
func (e *Editor) Create(email, passwordHash, quota string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	cfg := e.Config()
	if _, ok := cfg.Account(email); ok {
		return ErrExists
	}
	return e.edit(email, func(root *yaml.Node, local string) error {
		_, domain, _ := strings.Cut(email, "@")
		if st := mapGet(root, "storage"); st != nil {
			if t := mapGet(st, "type"); t != nil && t.Value == config.StorageSystemUser {
				return fmt.Errorf("%s is a system_user domain: add its mailboxes in the domain file", domain)
			}
		}
		if al := mapGet(root, "aliases"); al != nil && mapGet(al, local) != nil {
			return ErrExists
		}
		users := mapGet(root, "users")
		if users == nil || users.Kind != yaml.SequenceNode {
			users = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			mapSet(root, "users", users)
		}
		m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		mapSet(m, "email", Str(email))
		mapSet(m, "maildir", Str("/var/mail/"+domain+"/"+local))
		mapSet(m, "password_hash", Str(passwordHash))
		if quota != "" {
			mapSet(m, "quota", Str(quota))
		}
		users.Content = append(users.Content, m)
		return nil
	})
}

// Remove deletes a virtual mailbox from its domain's file. The mail on
// disk is left alone.
func (e *Editor) Remove(email string) error {
	return e.edit(email, func(root *yaml.Node, local string) error {
		acct, ok := findAccount(root, email, local)
		if !ok {
			return ErrNotFound
		}
		if acct.Bound {
			return fmt.Errorf("%s is the bound account of a system_user domain: remove the domain file instead", email)
		}
		users := mapGet(root, "users")
		for i, n := range users.Content {
			if n == acct.Node {
				users.Content = append(users.Content[:i], users.Content[i+1:]...)
				break
			}
		}
		return nil
	})
}

// edit loads email's domain file as a tree, runs fn, then checks,
// writes and reloads.
func (e *Editor) edit(email string, fn func(root *yaml.Node, local string) error) error {
	email = strings.ToLower(strings.TrimSpace(email))
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || domain == "" {
		return fmt.Errorf("%q: not an email address", email)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	cfg := e.Config()
	if !cfg.HasDomain(domain) {
		return ErrNotFound
	}
	name := domain + ".yaml"
	path := filepath.Join(cfg.DomainsDir, name)
	old, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(old, &doc); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if doc.Kind == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("%s: not a YAML mapping", path)
	}
	if err := fn(doc.Content[0], local); err != nil {
		return err
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return err
	}
	enc.Close()

	if _, err := config.CheckDomainFile(e.CfgPath, name, buf.Bytes()); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := writeAtomic(path, buf.Bytes(), fi.Mode().Perm()); err != nil {
		return err
	}
	if e.Reload != nil {
		if err := e.Reload(); err != nil {
			// The checked file failed to reload anyway (something else
			// changed meanwhile): put the old one back.
			writeAtomic(path, old, fi.Mode().Perm())
			e.Reload()
			return fmt.Errorf("%w: %v", ErrInvalid, err)
		}
	}
	return nil
}

// findAccount locates an account's mapping: a users entry with that
// email, or the storage block when the address is the bound account of
// a system_user domain.
func findAccount(root *yaml.Node, email, local string) (Account, bool) {
	email = strings.ToLower(email)
	if users := mapGet(root, "users"); users != nil && users.Kind == yaml.SequenceNode {
		for _, n := range users.Content {
			if n.Kind != yaml.MappingNode {
				continue
			}
			if v := mapGet(n, "email"); v != nil && strings.EqualFold(strings.TrimSpace(v.Value), email) {
				return Account{Node: n}, true
			}
		}
	}
	if st := mapGet(root, "storage"); st != nil && st.Kind == yaml.MappingNode {
		t, u := mapGet(st, "type"), mapGet(st, "user")
		if t != nil && t.Value == config.StorageSystemUser && u != nil && strings.EqualFold(u.Value, local) {
			return Account{Node: st, Bound: true}, true
		}
	}
	return Account{}, false
}

// writeAtomic replaces path with data through a temporary file in the
// same directory.
func writeAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op after the rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, perm); err != nil {
		return err
	}
	chownLike(name, path)
	return os.Rename(name, path)
}

// Str is a string scalar node.
func Str(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v} }

// Bool is a boolean scalar node.
func Bool(v bool) *yaml.Node {
	s := "false"
	if v {
		s = "true"
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: s}
}

// Value encodes any value as a node (a struct becomes a mapping with
// its yaml tags).
func Value(v any) (*yaml.Node, error) {
	n := &yaml.Node{}
	if err := n.Encode(v); err != nil {
		return nil, err
	}
	return n, nil
}

func mapGet(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func mapSet(m *yaml.Node, key string, v *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = v
			return
		}
	}
	m.Content = append(m.Content, Str(key), v)
}

func mapDel(m *yaml.Node, key string) bool {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return true
		}
	}
	return false
}
