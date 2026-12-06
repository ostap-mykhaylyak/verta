package imap

// Shared mailboxes and ACL (RFC 4314).
//
// A mailbox can be opened to other accounts of the server in the domain
// file (share: read_write / read_only). Those accounts see it under the
// "Shared." namespace: Shared.info is its INBOX, Shared.info.Sent its
// Sent folder. Rights come from the configuration only: MYRIGHTS,
// GETACL and LISTRIGHTS report them, SETACL and DELETEACL are refused,
// so who can read whose mail is decided in one reviewed place.

import (
	"strings"

	"github.com/ostap-mykhaylyak/verta/internal/maildir"
)

// SharedBox is a mailbox another account opened to the session's user.
type SharedBox struct {
	// Label is its name under the Shared namespace.
	Label string
	// Owner is the mailbox's address, Root its maildir.
	Owner, Root string
	ReadOnly    bool
}

// sharedPrefix is the namespace of the shared mailboxes.
const sharedPrefix = "Shared"

// Rights, RFC 4314: the owner has everything; a read-write member all
// but administration; a read-only member may look up and read.
const (
	rightsOwner     = "lrswipkxtecda"
	rightsReadWrite = "lrswipkxtecd"
	rightsReadOnly  = "lr"
)

// target is a client mailbox name resolved onto disk.
type target struct {
	root     string
	folder   string
	owner    string // "" for the user's own mailboxes
	readOnly bool
}

// shares returns the mailboxes shared with the user, read per call so
// a reload is seen without a new login.
func (s *session) shares() []SharedBox {
	if s.srv.backend.Shared == nil || s.user == "" {
		return nil
	}
	return s.srv.backend.Shared(s.user)
}

// resolve maps a client mailbox name onto an account root and folder.
// ok is false for a name that cannot be a mailbox (unsafe, or the bare
// Shared namespace). Existence is not checked here.
func (s *session) resolve(name string) (t target, ok bool) {
	name = normalizeMailbox(name)
	if shares := s.shares(); len(shares) > 0 {
		if strings.EqualFold(name, sharedPrefix) {
			return target{}, false
		}
		if rest, found := cutPrefixFold(name, sharedPrefix+"."); found {
			for _, b := range shares {
				t := target{root: b.Root, owner: b.Owner, readOnly: b.ReadOnly}
				if strings.EqualFold(rest, b.Label) {
					t.folder = maildir.Inbox
					return t, true
				}
				if sub, found := cutPrefixFold(rest, b.Label+"."); found && maildir.ValidFolder(sub) {
					t.folder = sub
					return t, true
				}
			}
			return target{}, false
		}
	}
	if name != maildir.Inbox && !maildir.ValidFolder(name) {
		return target{}, false
	}
	return target{root: s.root, folder: name}, true
}

// open resolves a name and opens it, only when it exists: a SELECT or
// an APPEND never creates a folder as a side effect.
func (s *session) open(name string) (*maildir.Mailbox, target, bool) {
	t, ok := s.resolve(name)
	if !ok || !maildir.FolderExists(t.root, t.folder) {
		return nil, t, false
	}
	mb, err := maildir.OpenMailbox(t.root, t.folder)
	if err != nil {
		return nil, t, false
	}
	return mb, t, true
}

// rights returns the RFC 4314 rights the user has on a resolved mailbox.
func (t target) rights() string {
	switch {
	case t.owner == "":
		return rightsOwner
	case t.readOnly:
		return rightsReadOnly
	}
	return rightsReadWrite
}

// sharedListing adds the Shared namespace to a LIST answer.
func (s *session) sharedListing() []listEntry {
	shares := s.shares()
	if len(shares) == 0 {
		return nil
	}
	out := []listEntry{{name: sharedPrefix, attrs: `\Noselect \HasChildren`}}
	for _, b := range shares {
		base := sharedPrefix + "." + b.Label
		folders, err := maildir.Folders(b.Root)
		if err != nil {
			continue
		}
		for _, f := range folders {
			if f == maildir.Inbox {
				out = append(out, listEntry{name: base})
			} else {
				out = append(out, listEntry{name: base + "." + f})
			}
		}
	}
	return out
}

type listEntry struct {
	name  string
	attrs string
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return s, false
	}
	return s[len(prefix):], true
}

// cmdMyRights answers MYRIGHTS <mailbox>.
func (s *session) cmdMyRights(tag string, p *parser) {
	s.requireAuth(tag, func() {
		nameTok, err := p.next()
		if err != nil {
			s.out("%s BAD MYRIGHTS needs a mailbox", tag)
			return
		}
		_, t, ok := s.open(nameTok.str)
		if !ok {
			s.out("%s NO mailbox does not exist", tag)
			return
		}
		s.out("* MYRIGHTS %s %s", quote(nameTok.str), t.rights())
		s.out("%s OK MYRIGHTS completed", tag)
	})
}

// cmdGetACL answers GETACL <mailbox>: only on the user's own mailboxes
// (it takes the administer right).
func (s *session) cmdGetACL(tag string, p *parser) {
	s.requireAuth(tag, func() {
		nameTok, err := p.next()
		if err != nil {
			s.out("%s BAD GETACL needs a mailbox", tag)
			return
		}
		_, t, ok := s.open(nameTok.str)
		if !ok {
			s.out("%s NO mailbox does not exist", tag)
			return
		}
		if t.owner != "" {
			s.out("%s NO [NOPERM] only the owner can read the access list", tag)
			return
		}
		line := "* ACL " + quote(nameTok.str) + " " + quote(s.user) + " " + rightsOwner
		if s.srv.backend.Members != nil {
			rw, ro := s.srv.backend.Members(s.user)
			for _, m := range rw {
				line += " " + quote(m) + " " + rightsReadWrite
			}
			for _, m := range ro {
				line += " " + quote(m) + " " + rightsReadOnly
			}
		}
		s.out("%s", line)
		s.out("%s OK GETACL completed", tag)
	})
}

// cmdListRights answers LISTRIGHTS <mailbox> <identifier>.
func (s *session) cmdListRights(tag string, p *parser) {
	s.requireAuth(tag, func() {
		nameTok, err1 := p.next()
		idTok, err2 := p.next()
		if err1 != nil || err2 != nil {
			s.out("%s BAD LISTRIGHTS needs a mailbox and an identifier", tag)
			return
		}
		if _, _, ok := s.open(nameTok.str); !ok {
			s.out("%s NO mailbox does not exist", tag)
			return
		}
		s.out(`* LISTRIGHTS %s %s "" l r s w i p k x t e c d a`, quote(nameTok.str), quote(idTok.str))
		s.out("%s OK LISTRIGHTS completed", tag)
	})
}
