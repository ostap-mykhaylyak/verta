// Package vacation sends out-of-office replies under the rules of
// RFC 3834, which exist so an auto-reply never becomes a source of
// backscatter or of a loop between two robots:
//
//   - one reply per sender per interval (default a week), remembered
//     across restarts;
//   - never to a null or robot sender (bounces, MAILER-DAEMON,
//     owner-/-request list addresses, noreply);
//   - never to a message that is itself automatic (Auto-Submitted),
//     comes from a list (List-Id and friends, Precedence bulk/list/
//     junk) or was filed as spam;
//   - only when the mailbox is named in To or Cc, so Bcc'd mail and
//     list traffic stay quiet;
//   - the reply carries Auto-Submitted: auto-replied and an empty
//     envelope sender, so the other side does not answer it in turn.
package vacation

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Message is what the decision needs to know about one delivery.
type Message struct {
	// Mailbox is the address of the mailbox on vacation.
	Mailbox string
	// Addresses are every address that counts as "this mailbox" in To
	// or Cc: the mailbox, the address it was reached at (an alias), its
	// send_as addresses.
	Addresses []string
	// EnvelopeFrom is the SMTP MAIL FROM ("" for a bounce).
	EnvelopeFrom string
	// Spam is true when the message was filed as spam.
	Spam bool
	// Raw is the message as delivered.
	Raw []byte
}

// Skip reasons, also logged.
const (
	SkipNullSender = "null_sender"
	SkipRobot      = "robot_sender"
	SkipAuto       = "auto_submitted"
	SkipList       = "mailing_list"
	SkipSpam       = "spam"
	SkipNotNamed   = "not_in_to_cc"
	SkipSelf       = "self"
	SkipRecent     = "already_replied"
)

// Check applies the RFC 3834 rules that depend on the message alone.
// It returns "" when a reply is allowed, the reason otherwise.
func Check(m Message) string {
	from := strings.ToLower(strings.TrimSpace(m.EnvelopeFrom))
	if from == "" {
		return SkipNullSender
	}
	if robotSender(from) {
		return SkipRobot
	}
	for _, a := range m.Addresses {
		if strings.EqualFold(a, from) {
			return SkipSelf
		}
	}
	if m.Spam {
		return SkipSpam
	}
	msg, err := mail.ReadMessage(bytes.NewReader(m.Raw))
	if err != nil {
		return SkipNotNamed
	}
	h := msg.Header
	if v := strings.ToLower(strings.TrimSpace(h.Get("Auto-Submitted"))); v != "" && v != "no" {
		return SkipAuto
	}
	for _, k := range []string{"List-Id", "List-Unsubscribe", "List-Post", "List-Help", "Mailing-List", "X-Mailing-List"} {
		if h.Get(k) != "" {
			return SkipList
		}
	}
	switch strings.ToLower(strings.TrimSpace(h.Get("Precedence"))) {
	case "bulk", "list", "junk":
		return SkipList
	}
	// Feedback loops, autoresponders and campaign tools that do not set
	// Auto-Submitted still mark themselves with these.
	if h.Get("X-Autoreply") != "" || h.Get("X-Autorespond") != "" ||
		strings.EqualFold(h.Get("X-Auto-Response-Suppress"), "All") {
		return SkipAuto
	}
	if !named(h, m.Addresses) {
		return SkipNotNamed
	}
	return ""
}

// robotSender recognizes envelope senders that are machines (RFC 3834
// section 2 and long practice).
func robotSender(addr string) bool {
	local, _, _ := strings.Cut(addr, "@")
	switch {
	case local == "mailer-daemon", local == "postmaster", local == "listserv",
		local == "majordomo", local == "mailman":
		return true
	case strings.HasPrefix(local, "owner-"), strings.HasSuffix(local, "-request"),
		strings.HasSuffix(local, "-bounces"), strings.HasPrefix(local, "bounce"):
		return true
	case strings.Contains(local, "noreply"), strings.Contains(local, "no-reply"),
		strings.Contains(local, "donotreply"), strings.Contains(local, "do-not-reply"):
		return true
	}
	return false
}

// named reports whether one of addrs appears in To or Cc.
func named(h mail.Header, addrs []string) bool {
	for _, k := range []string{"To", "Cc"} {
		list, err := h.AddressList(k)
		if err != nil {
			// A header the parser cannot read: fall back to a substring
			// match, which only ever errs towards staying quiet less.
			v := strings.ToLower(h.Get(k))
			for _, a := range addrs {
				if a != "" && strings.Contains(v, strings.ToLower(a)) {
					return true
				}
			}
			continue
		}
		for _, x := range list {
			for _, a := range addrs {
				if strings.EqualFold(x.Address, a) {
					return true
				}
			}
		}
	}
	return false
}

// Reply is the auto-reply to send.
type Reply struct {
	// From is the mailbox on vacation (the From header).
	From string
	// To is the original envelope sender.
	To      string
	Subject string
	Body    string
}

// Build renders the reply as an RFC 5322 message in reply to orig.
// subject "" becomes "Auto: " and the original subject.
func Build(hostname string, r Reply, orig []byte, now time.Time) []byte {
	var origSubject, origID, origRefs string
	if msg, err := mail.ReadMessage(bytes.NewReader(orig)); err == nil {
		dec := new(mime.WordDecoder)
		origSubject = msg.Header.Get("Subject")
		if d, err := dec.DecodeHeader(origSubject); err == nil {
			origSubject = d
		}
		origID = strings.TrimSpace(msg.Header.Get("Message-ID"))
		origRefs = strings.TrimSpace(msg.Header.Get("References"))
	}
	subject := r.Subject
	if subject == "" {
		subject = "Auto: " + strings.Join(strings.Fields(origSubject), " ")
	}

	var b bytes.Buffer
	hdr := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	hdr("From", "<"+r.From+">")
	hdr("To", "<"+r.To+">")
	hdr("Subject", mime.QEncoding.Encode("utf-8", subject))
	hdr("Date", now.Format(time.RFC1123Z))
	hdr("Message-ID", "<"+randomID()+"@"+hostname+">")
	if origID != "" {
		hdr("In-Reply-To", origID)
		refs := origID
		if origRefs != "" {
			refs = origRefs + " " + origID
		}
		hdr("References", refs)
	}
	hdr("Auto-Submitted", "auto-replied")
	// Microsoft clients do not read Auto-Submitted; these keep an
	// Exchange user's own out-of-office from answering ours.
	hdr("X-Auto-Response-Suppress", "All")
	hdr("Precedence", "auto_reply")
	hdr("MIME-Version", "1.0")
	hdr("Content-Type", "text/plain; charset=utf-8")
	hdr("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	body := strings.ReplaceAll(strings.ReplaceAll(r.Body, "\r\n", "\n"), "\n", "\r\n")
	qp := quotedprintable.NewWriter(&b)
	qp.Write([]byte(body))
	qp.Close()
	if !bytes.HasSuffix(b.Bytes(), []byte("\r\n")) {
		b.WriteString("\r\n")
	}
	return b.Bytes()
}

func randomID() string {
	var buf [12]byte
	rand.Read(buf[:])
	return "vacation." + hex.EncodeToString(buf[:])
}

// Tracker remembers whom each mailbox has answered, so a sender gets
// one reply per interval, across restarts.
type Tracker struct {
	path string
	mu   sync.Mutex
	// sent: mailbox -> sender -> time of the last reply.
	sent  map[string]map[string]time.Time
	dirty bool
}

// Open loads the tracker state from path ("" keeps it in memory). A
// missing file is an empty state.
func Open(path string) (*Tracker, error) {
	t := &Tracker{path: path, sent: map[string]map[string]time.Time{}}
	if path == "" {
		return t, nil
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return t, nil
	}
	if err != nil {
		return t, err
	}
	if err := json.Unmarshal(b, &t.sent); err != nil {
		t.sent = map[string]map[string]time.Time{}
		return t, fmt.Errorf("%s: %w", path, err)
	}
	return t, nil
}

// Claim records a reply from mailbox to sender and reports true, unless
// one was already sent within interval (then false and nothing changes).
func (t *Tracker) Claim(mailbox, sender string, interval time.Duration, now time.Time) bool {
	mailbox, sender = strings.ToLower(mailbox), strings.ToLower(sender)
	t.mu.Lock()
	defer t.mu.Unlock()
	m := t.sent[mailbox]
	if m == nil {
		m = map[string]time.Time{}
		t.sent[mailbox] = m
	}
	if last, ok := m[sender]; ok && now.Sub(last) < interval {
		return false
	}
	m[sender] = now
	t.dirty = true
	return true
}

// Prune drops entries older than maxAge (the longest interval in use),
// so the state does not grow without bound.
func (t *Tracker) Prune(maxAge time.Duration, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for mb, m := range t.sent {
		for s, at := range m {
			if now.Sub(at) > maxAge {
				delete(m, s)
				t.dirty = true
			}
		}
		if len(m) == 0 {
			delete(t.sent, mb)
		}
	}
}

// Save writes the state when it changed.
func (t *Tracker) Save() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.path == "" || !t.dirty {
		return nil
	}
	b, err := json.Marshal(t.sent)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(t.path), filepath.Base(t.path)+".tmp*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), t.path); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	t.dirty = false
	return nil
}
