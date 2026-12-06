package smtp

import (
	"bufio"
	"bytes"
	stdtls "crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	"github.com/ostap-mykhaylyak/verta/internal/auth"
	"github.com/ostap-mykhaylyak/verta/internal/filter"
	"github.com/ostap-mykhaylyak/verta/internal/logging"
	"github.com/ostap-mykhaylyak/verta/internal/mailhdr"
	"github.com/ostap-mykhaylyak/verta/internal/ratelimit"
	"github.com/ostap-mykhaylyak/verta/internal/routing"
)

const (
	// cmdTimeout bounds the wait for the next command line.
	cmdTimeout = 5 * time.Minute
	// dataTimeout bounds the whole DATA transfer.
	dataTimeout = 10 * time.Minute
	// maxLine bounds a single command line.
	maxLine = 2048
)

// session is one SMTP connection.
type session struct {
	srv  *Server
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
	ip   string
	log  *slog.Logger // the server log, tagged with this session's ID

	helo    string
	tls     bool
	authed  string // authenticated user address, "" = none
	from    string
	fromSet bool
	rcpts   []rcpt
	queued  []string // queue IDs created by the current DATA
}

type rcpt struct {
	addr   string
	remote bool   // submission relay: enqueue instead of deliver
	domain string // recipient domain, for the SRS forward-domain
	plan   routing.Plan
}

func newSession(srv *Server, conn net.Conn, ip string) *session {
	return &session{
		srv:  srv,
		conn: conn,
		r:    bufio.NewReaderSize(conn, 4096),
		w:    bufio.NewWriterSize(conn, 4096),
		ip:   ip,
		log:  srv.log.With("session_id", logging.NewSessionID()),
		tls:  srv.set.Load().ImplicitTLS,
	}
}

func (s *session) set() *Settings { return s.srv.set.Load() }

func (s *session) reply(line string) error {
	s.w.WriteString(line)
	s.w.WriteString("\r\n")
	return s.w.Flush()
}

// readLine reads one CRLF-terminated command line, enforcing maxLine.
func (s *session) readLine() (string, error) {
	s.conn.SetReadDeadline(time.Now().Add(cmdTimeout))
	line, err := s.r.ReadSlice('\n')
	if err == bufio.ErrBufferFull || len(line) > maxLine {
		// Drain the rest of the oversized line.
		for err == bufio.ErrBufferFull {
			_, err = s.r.ReadSlice('\n')
		}
		s.reply("500 5.5.2 line too long")
		return "", nil // caller loops for the next command
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

func (s *session) run() {
	defer s.conn.Close()

	set := s.set()
	if err := s.reply("220 " + set.Hostname + " ESMTP Verta"); err != nil {
		return
	}

	for {
		line, err := s.readLine()
		if err != nil {
			return // timeout or client gone
		}
		if line == "" {
			continue
		}
		cmd, arg, _ := strings.Cut(line, " ")
		var quit bool
		switch strings.ToUpper(cmd) {
		case "HELO":
			quit = s.cmdHelo(arg, false)
		case "EHLO":
			quit = s.cmdHelo(arg, true)
		case "STARTTLS":
			quit = s.cmdStartTLS()
		case "MAIL":
			s.cmdMail(arg)
		case "RCPT":
			s.cmdRcpt(arg)
		case "DATA":
			quit = s.cmdData()
		case "RSET":
			s.resetTransaction()
			s.reply("250 2.0.0 OK")
		case "NOOP":
			s.reply("250 2.0.0 OK")
		case "QUIT":
			s.reply("221 2.0.0 " + s.set().Hostname + " closing connection")
			return
		case "VRFY", "EXPN":
			// Permanently disabled: user enumeration.
			s.reply("502 5.5.1 command disabled")
		case "AUTH":
			s.cmdAuth(arg)
		case "HELP":
			s.reply("214 2.0.0 see RFC 5321")
		default:
			s.reply("500 5.5.1 command not recognized")
		}
		if quit {
			return
		}
	}
}

func (s *session) resetTransaction() {
	s.from = ""
	s.fromSet = false
	s.rcpts = nil
}

func (s *session) cmdHelo(arg string, extended bool) (quit bool) {
	if arg == "" {
		s.reply("501 5.5.4 hostname required")
		return false
	}
	s.helo = sanitizeHelo(arg)
	s.resetTransaction()
	set := s.set()
	if !extended {
		s.reply("250 " + set.Hostname)
		return false
	}
	caps := []string{
		"250-" + set.Hostname,
		"250-PIPELINING",
		fmt.Sprintf("250-SIZE %d", set.MaxSize),
		"250-8BITMIME",
		"250-SMTPUTF8",
	}
	if set.TLS != nil && !s.tls {
		caps = append(caps, "250-STARTTLS")
	}
	// AUTH is offered only on submission and only over TLS: PLAIN and
	// LOGIN carry the password, they never travel in clear.
	if set.Mode == ModeSubmission && s.tls && s.srv.backend.Authenticate != nil {
		caps = append(caps, "250-AUTH PLAIN LOGIN")
	}
	caps[len(caps)-1] = "250 " + caps[len(caps)-1][4:]
	for _, c := range caps[:len(caps)-1] {
		s.w.WriteString(c + "\r\n")
	}
	s.reply(caps[len(caps)-1])
	return false
}

func (s *session) cmdStartTLS() (quit bool) {
	set := s.set()
	switch {
	case set.TLS == nil:
		s.reply("454 4.7.0 TLS not available")
		return false
	case s.tls:
		s.reply("503 5.5.1 already in TLS")
		return false
	}
	if err := s.reply("220 2.0.0 ready to start TLS"); err != nil {
		return true
	}
	tlsConn := stdtls.Server(s.conn, set.TLS)
	s.conn.SetReadDeadline(time.Now().Add(cmdTimeout))
	if err := tlsConn.Handshake(); err != nil {
		s.log.Warn("starttls handshake failed",
			"event", "tls_error", "protocol", "smtp", "ip", s.ip, "error", err.Error())
		return true
	}
	s.conn = tlsConn
	s.r = bufio.NewReaderSize(tlsConn, 4096)
	s.w = bufio.NewWriterSize(tlsConn, 4096)
	s.tls = true
	// RFC 3207: the protocol state resets, the client must EHLO again.
	s.helo = ""
	s.resetTransaction()
	return false
}

// cmdAuth implements AUTH PLAIN and AUTH LOGIN, submission-only and
// TLS-only.
func (s *session) cmdAuth(arg string) {
	set := s.set()
	if set.Mode != ModeSubmission || s.srv.backend.Authenticate == nil {
		s.reply("503 5.5.1 authentication not available on this port")
		return
	}
	if !s.tls {
		s.reply("530 5.7.0 must issue STARTTLS first")
		return
	}
	if s.authed != "" {
		s.reply("503 5.5.1 already authenticated")
		return
	}

	mech, rest, _ := strings.Cut(arg, " ")
	var user, pass string
	var ok bool
	switch strings.ToUpper(mech) {
	case "PLAIN":
		user, pass, ok = s.authPlain(rest)
	case "LOGIN":
		user, pass, ok = s.authLogin()
	default:
		s.reply("504 5.5.4 mechanism not supported")
		return
	}
	if !ok {
		return // reply already sent
	}

	switch err := s.srv.backend.Authenticate(user, pass, s.ip); {
	case err == nil:
		s.authed = strings.ToLower(user)
		set.Stats.IncAuthOK()
		s.log.Info("authentication succeeded",
			"event", "auth_ok", "protocol", "smtp", "ip", s.ip, "user", s.authed)
		s.reply("235 2.7.0 authentication successful")
	case errors.Is(err, auth.ErrLocked):
		s.log.Warn("authentication locked out",
			"event", "auth_locked", "protocol", "smtp", "ip", s.ip, "user", user, "action", "reject")
		s.reply("454 4.7.0 too many failed attempts, try again later")
	default:
		set.Stats.IncAuthFail()
		s.log.Warn("authentication failed",
			"event", "auth_failed", "protocol", "smtp", "ip", s.ip, "user", user, "action", "reject")
		s.reply("535 5.7.8 authentication credentials invalid")
	}
}

// authPlain handles AUTH PLAIN with or without an initial response.
func (s *session) authPlain(initial string) (user, pass string, ok bool) {
	resp := initial
	if resp == "" {
		if err := s.reply("334 "); err != nil {
			return "", "", false
		}
		line, err := s.readLine()
		if err != nil || line == "*" {
			s.reply("501 5.7.0 authentication cancelled")
			return "", "", false
		}
		resp = line
	}
	raw, err := base64.StdEncoding.DecodeString(resp)
	if err != nil {
		s.reply("501 5.5.2 invalid base64")
		return "", "", false
	}
	// authzid \0 authcid \0 password
	parts := strings.Split(string(raw), "\x00")
	if len(parts) != 3 || parts[1] == "" {
		s.reply("501 5.5.2 invalid PLAIN response")
		return "", "", false
	}
	return parts[1], parts[2], true
}

// authLogin handles the two-step AUTH LOGIN dialogue.
func (s *session) authLogin() (user, pass string, ok bool) {
	for i, prompt := range []string{"334 VXNlcm5hbWU6", "334 UGFzc3dvcmQ6"} {
		if err := s.reply(prompt); err != nil {
			return "", "", false
		}
		line, err := s.readLine()
		if err != nil || line == "*" {
			s.reply("501 5.7.0 authentication cancelled")
			return "", "", false
		}
		raw, derr := base64.StdEncoding.DecodeString(line)
		if derr != nil {
			s.reply("501 5.5.2 invalid base64")
			return "", "", false
		}
		if i == 0 {
			user = string(raw)
		} else {
			pass = string(raw)
		}
	}
	return user, pass, true
}

func (s *session) cmdMail(arg string) {
	if s.helo == "" {
		s.reply("503 5.5.1 send HELO/EHLO first")
		return
	}
	if s.fromSet {
		s.reply("503 5.5.1 nested MAIL command")
		return
	}
	set := s.set()
	if set.Mode == ModeSubmission && s.authed == "" {
		s.reply("530 5.7.0 authentication required")
		return
	}
	addr, params, err := parsePath(arg, "FROM:")
	if err != nil {
		s.reply("501 5.5.4 " + err.Error())
		return
	}
	size, err := sizeParam(params)
	if err != nil {
		s.reply("501 5.5.4 invalid SIZE parameter")
		return
	}
	if size > set.MaxSize {
		s.reply(fmt.Sprintf("552 5.3.4 message exceeds maximum size %d", set.MaxSize))
		return
	}
	addr = strings.ToLower(addr)
	// Submission: the sender identity is the authenticated user (or an
	// address granted to it by send_as), not whatever the client
	// claims. A spoofed envelope sender is refused and logged.
	if set.Mode == ModeSubmission && !s.maySendAs(addr) {
		s.log.Warn("sender spoof rejected",
			"event", "sender_mismatch", "protocol", "smtp", "ip", s.ip,
			"user", s.authed, "claimed", addr, "where", "envelope", "action", "reject")
		s.reply("553 5.7.1 sender address not allowed for the authenticated user")
		return
	}
	// addr may be empty on port 25: the null reverse-path of bounces.
	s.from = addr
	s.fromSet = true
	s.reply("250 2.1.0 OK")
}

func (s *session) cmdRcpt(arg string) {
	if !s.fromSet {
		s.reply("503 5.5.1 need MAIL before RCPT")
		return
	}
	set := s.set()
	if len(s.rcpts) >= set.MaxRecipients {
		s.reply("452 4.5.3 too many recipients")
		return
	}
	addr, _, err := parsePath(arg, "TO:")
	if err != nil {
		s.reply("501 5.5.4 " + err.Error())
		return
	}
	addr = strings.ToLower(strings.TrimSpace(addr))
	// RFC 5321 requires accepting a bare <postmaster>.
	if addr == "postmaster" {
		if pm := s.srv.backend.Postmaster(); pm != "" {
			addr = pm
		}
	}
	_, domain, ok := splitAddr(addr)
	if !ok {
		s.reply("501 5.1.3 invalid address")
		return
	}

	local := s.srv.backend.IsLocalDomain(domain)
	if set.Mode == ModeInbound {
		// ANTI OPEN RELAY: port 25 only ever accepts mail FOR the
		// hosted domains. Everything else is refused,
		// unconditionally.
		if !local {
			set.Stats.IncRelayDeny()
			s.log.Warn("relay denied",
				"event", "relay_denied", "protocol", "smtp", "ip", s.ip,
				"from", s.from, "rcpt", addr, "action", "reject")
			s.reply("554 5.7.1 relay access denied")
			return
		}
		if !set.Limits.RcptAllowed(s.ip) {
			s.log.Warn("recipient rate limited",
				"event", "ratelimit", "protocol", "smtp", "ip", s.ip, "action", "reject_rcpt")
			s.reply("452 4.4.5 too many recipients, slow down")
			return
		}
	} else {
		// Submission: per-user outbound protection (compromised
		// account containment).
		if !set.OutLimits.RcptAllowed(s.authed) {
			s.log.Warn("outbound recipient limit exceeded",
				"event", "ratelimit_out", "protocol", "smtp", "ip", s.ip,
				"user", s.authed, "action", "reject_rcpt")
			s.reply("452 4.4.5 recipient quota exceeded, try again later")
			return
		}
	}

	// Custom per-dimension limits (per recipient, recipient domain,
	// sender, sender domain, IP). Checked for every recipient, local or
	// relayed, before the recipient is accepted.
	if ok, dim := set.Governor.RcptAllowed(s.direction(), s.limitValues(addr, domain)); !ok {
		s.log.Warn("recipient rate limited by rule",
			"event", "ratelimit_rule", "protocol", "smtp", "ip", s.ip,
			"dimension", dim, "rcpt", addr, "action", "reject_rcpt")
		s.reply("452 4.4.5 recipient rate limit exceeded, try again later")
		return
	}

	if !local {
		// Remote recipient on submission: relay via the queue.
		s.rcpts = append(s.rcpts, rcpt{addr: addr, remote: true})
		s.reply("250 2.1.5 OK")
		return
	}
	plan, ok := s.srv.backend.Route(addr)
	if !ok {
		s.reply("550 5.1.1 no such user here")
		return
	}
	// An internal-only list takes mail from the authenticated users of
	// its own domain, never from port 25, where any sender can claim to
	// be one of them.
	if s.srv.backend.InternalOnly != nil && s.srv.backend.InternalOnly(addr) {
		_, userDomain, _ := splitAddr(s.authed)
		if set.Mode != ModeSubmission || s.authed == "" || userDomain != domain {
			s.log.Warn("internal-only recipient refused",
				"event", "internal_only", "protocol", "smtp", "ip", s.ip,
				"from", s.from, "user", s.authed, "rcpt", addr, "action", "reject")
			s.reply("550 5.7.1 this address accepts mail from its own domain only")
			return
		}
	}
	s.rcpts = append(s.rcpts, rcpt{addr: addr, domain: domain, plan: plan})
	s.reply("250 2.1.5 OK")
}

func (s *session) cmdData() (quit bool) {
	if len(s.rcpts) == 0 {
		s.reply("503 5.5.1 need RCPT before DATA")
		return false
	}
	set := s.set()
	if set.Mode == ModeInbound {
		if !set.Limits.MsgAllowed(s.ip) {
			s.log.Warn("message rate limited",
				"event", "ratelimit", "protocol", "smtp", "ip", s.ip, "action", "reject_message")
			s.reply("421 4.7.0 too many messages, closing connection")
			return true
		}
	} else if !set.OutLimits.MsgAllowed(s.authed) {
		s.log.Warn("outbound message limit exceeded",
			"event", "ratelimit_out", "protocol", "smtp", "ip", s.ip,
			"user", s.authed, "action", "suspend_sending")
		s.reply("452 4.2.1 sending quota exceeded, try again later")
		return false
	} else if s.srv.backend.MaySend != nil {
		// Reputation and warm-up: a burned sender or a brand-new
		// domain over its daily ramp is held back here.
		_, domain, _ := splitAddr(s.authed)
		if ok, reason := s.srv.backend.MaySend(s.authed, domain); !ok {
			s.log.Warn("sending refused by reputation",
				"event", "reputation_block", "protocol", "smtp", "ip", s.ip,
				"user", s.authed, "reason", reason, "action", "reject")
			s.reply("450 4.7.1 " + reason)
			return false
		}
	}
	// Custom per-dimension message limits (per recipient/recipient
	// domain: one message token per distinct destination; per
	// sender/IP: one per message).
	if ok, dim := set.Governor.MsgAllowed(s.direction(), s.limitValues("", ""), s.rcptAddrs(), splitRcptAddr); !ok {
		s.log.Warn("message rate limited by rule",
			"event", "ratelimit_rule", "protocol", "smtp", "ip", s.ip,
			"dimension", dim, "action", "reject_message")
		s.reply("452 4.4.5 message rate limit exceeded, try again later")
		return false
	}
	if err := s.reply("354 end data with <CRLF>.<CRLF>"); err != nil {
		return true
	}

	s.conn.SetReadDeadline(time.Now().Add(dataTimeout))
	dot := textproto.NewReader(s.r).DotReader()
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(dot, set.MaxSize+1))
	if err != nil {
		return true // client gone or timeout
	}
	if n > set.MaxSize {
		// Consume the rest of the message so the channel stays usable.
		if _, err := io.Copy(io.Discard, dot); err != nil {
			return true
		}
		s.resetTransaction()
		s.reply(fmt.Sprintf("552 5.3.4 message exceeds maximum size %d", set.MaxSize))
		return false
	}

	// textproto.DotReader collapses the wire CRLF line endings to bare
	// LF. A mail message is canonically CRLF (RFC 5322), and storing it
	// as LF understates RFC822.SIZE by one byte per line: a client that
	// normalizes to CRLF then sees its cached copy disagree with the
	// server's size, discards it, and shows the raw source. Restoring
	// CRLF now also gives DKIM verification the exact bytes the sender
	// signed.
	body := ensureCRLF(buf.Bytes())
	spam := false
	var authResults []byte

	// Submission: the From header is what the recipient sees, so it
	// must name the user too (or a send_as address). Checking only
	// the envelope would let any account write "From: director@" on
	// its mail. A message without From (a script) gets the
	// authenticated user's address, as Postfix and sendmail do.
	var headerFrom []string
	if set.Mode == ModeSubmission {
		var bad string
		headerFrom, bad = s.checkHeaderFrom(body)
		if bad == missingFrom {
			body = append([]byte("From: <"+s.authed+">\r\n"), body...)
			headerFrom, bad = []string{s.authed}, ""
		}
		if bad != "" {
			s.log.Warn("sender spoof rejected",
				"event", "sender_mismatch", "protocol", "smtp", "ip", s.ip,
				"user", s.authed, "claimed", bad, "where", "header", "action", "reject")
			s.resetTransaction()
			s.reply("550 5.7.1 From header address not allowed for the authenticated user")
			return false
		}
	}

	// Inbound authentication pipeline: SPF/DKIM/DMARC on the raw
	// message, before any locally added header (DKIM verification
	// must see the message exactly as the signer's MTA sent it).
	if set.Mode == ModeInbound && s.srv.backend.Screen != nil {
		sr := s.srv.backend.Screen(s.ip, s.helo, s.from, body)
		switch sr.Action {
		case ScreenReject:
			set.Stats.IncRejected()
			s.log.Warn("message rejected by policy",
				"event", "policy_reject", "protocol", "smtp", "ip", s.ip,
				"from", s.from, "reason", sr.Reason, "action", "reject")
			s.resetTransaction()
			s.reply("550 5.7.1 " + sr.Reason)
			return false
		case ScreenQuarantine:
			set.Stats.IncSpam()
			s.log.Warn("message quarantined by policy",
				"event", "policy_quarantine", "protocol", "smtp", "ip", s.ip,
				"from", s.from, "reason", sr.Reason, "action", "quarantine")
			spam = true
		}
		authResults = append([]byte(sr.AuthResults), sr.SpamHeader...)
	}

	msg := s.assemble(body, authResults)

	// Submission: DKIM-sign with the key of the From header's domain,
	// when one exists: DMARC aligns the signature with the visible
	// From, which send_as may put in a different domain than the
	// envelope. Signing failures are logged but do not block the mail.
	if set.Mode == ModeSubmission && s.srv.backend.Sign != nil {
		signer := s.from
		if len(headerFrom) > 0 {
			signer = headerFrom[0]
		}
		if _, domain, ok := splitAddr(signer); ok {
			if signed, err := s.srv.backend.Sign(domain, msg); err == nil {
				msg = signed
			} else {
				s.log.Error("dkim signing failed",
					"event", "dkim_error", "protocol", "smtp",
					"user", s.authed, "domain", domain, "error", err.Error())
			}
		}
	}

	accepted := 0
	overQuota := false
	s.queued = nil
	for _, r := range s.rcpts {
		var err error
		if r.remote {
			var id string
			if id, err = s.srv.backend.Enqueue(s.from, r.addr, msg); err == nil {
				s.queued = append(s.queued, id)
			}
		} else {
			err = s.deliverPlan(r, spam, msg)
		}
		if err != nil {
			if errors.Is(err, errOverQuota) {
				overQuota = true // already logged in deliverPlan
			} else {
				s.log.Error("delivery failed",
					"event", "delivery_error", "protocol", "smtp", "ip", s.ip,
					"rcpt", r.addr, "error", err.Error())
			}
			continue
		}
		accepted++
	}
	if accepted == 0 {
		s.resetTransaction()
		if overQuota {
			// Full mailbox: temporary, so the sender retries and only
			// bounces on its own timeout — mail is never silently lost.
			s.reply("452 4.2.2 over quota, try again later")
		} else {
			s.reply("451 4.3.0 delivery failed, try again later")
		}
		return false
	}
	event := "message_in"
	set.Stats.IncReceived()
	if set.Mode == ModeSubmission {
		event = "message_submitted"
		set.Stats.IncSubmitted()
		if s.srv.backend.Sent != nil {
			_, domain, _ := splitAddr(s.authed)
			s.srv.backend.Sent(s.authed, domain, len(s.queued))
		}
	}
	// message_id and queue_ids tie this line to the delivery.log
	// lines of the same message.
	attrs := []any{"event", event, "protocol", "smtp", "ip", s.ip, "user", s.authed,
		"from", s.from, "rcpts", len(s.rcpts), "size", n, "tls", s.tls}
	if id := mailhdr.MessageID(msg); id != "" {
		attrs = append(attrs, "message_id", id)
	}
	if len(s.queued) > 0 {
		attrs = append(attrs, "queue_ids", s.queued)
	}
	s.log.Info("message accepted", attrs...)
	s.resetTransaction()
	s.reply("250 2.0.0 OK message accepted for delivery")
	return false
}

// deliverPlan executes a routed local recipient: it stores the message
// into each mailbox the address resolves to (applying that mailbox's
// filters) and relays a copy to each forward target. It succeeds when at
// least one destination accepted the message; a message a filter drops
// on purpose counts as delivered, without a bounce.
func (s *session) deliverPlan(r rcpt, spam bool, msg []byte) error {
	delivered := false
	overQuota := false
	var firstErr error

	for _, l := range r.plan.Local {
		out := filter.Apply(l.Filters, msg)
		if out.Discard {
			delivered = true // accepted and intentionally not stored
			continue
		}
		// Disk quota: hold (do not drop) a message that would overflow
		// the mailbox or its domain's shared allowance.
		if s.srv.backend.Quota != nil {
			if ok, reason := s.srv.backend.Quota(l.Mailbox, int64(len(msg))); !ok {
				overQuota = true
				s.log.Warn("delivery over quota",
					"event", "over_quota", "protocol", "smtp", "ip", s.ip,
					"rcpt", l.Mailbox.Email, "reason", reason, "action", "defer")
				continue
			}
		}
		folder := out.Folder
		if folder == "" && l.Tag != "" && s.srv.backend.PlusFolder != nil {
			if f, ok := s.srv.backend.PlusFolder(l.Mailbox, l.Tag); ok {
				folder = f
			}
		}
		junk := spam || out.Junk
		if junk {
			folder = "Spam" // policy quarantine wins over a folder rule
		}
		if err := s.srv.backend.Store(l.Mailbox, s.from, folder, out.Seen, out.Flagged, msg); err != nil {
			firstErr = err
			continue
		}
		delivered = true
		if s.srv.backend.AutoReply != nil {
			s.srv.backend.AutoReply(l.Mailbox, r.addr, s.from, junk, msg)
		}
		// Filter-driven forwards are best effort: the local copy is
		// already stored, and the relay queue persists and retries.
		for _, f := range out.Forward {
			s.forward(r.domain, f, msg)
		}
	}

	for _, rem := range r.plan.Remote {
		if err := s.forward(r.domain, rem, msg); err != nil {
			firstErr = err
		} else {
			delivered = true
		}
	}

	if !delivered {
		if firstErr != nil {
			return firstErr
		}
		if overQuota {
			return errOverQuota
		}
	}
	return nil
}

// errOverQuota marks a delivery held only because every local mailbox is
// over its disk quota, so the transaction answers 452 (retry) rather than
// a generic failure.
var errOverQuota = errors.New("recipient over quota")

// forward relays one copy to a remote address, if a Forward hook is
// wired. forwardDomain is the local domain doing the forwarding (the SRS
// envelope-sender domain).
func (s *session) forward(forwardDomain, rcpt string, msg []byte) error {
	if s.srv.backend.Forward == nil {
		return nil
	}
	id, err := s.srv.backend.Forward(s.from, forwardDomain, rcpt, msg)
	if err == nil {
		s.queued = append(s.queued, id)
	}
	return err
}

// assemble prepends the trace headers to the received body. Only the
// public hostname appears: never an internal IP or container name.
// Return-Path is NOT added here: it belongs to final delivery only,
// never to a message forwarded to another MTA.
func (s *session) assemble(body, extra []byte) []byte {
	set := s.set()
	with := "ESMTP"
	if s.tls {
		with = "ESMTPS"
	}
	if s.authed != "" {
		with = "ESMTPSA"
	}
	// The recorded source address is masked when it belongs to the
	// internal network of a containerized deployment: a message
	// relayed onward must not carry the host's private topology
	// (a webmail on the bridge submitting through verta is the
	// common case). Public addresses pass through unchanged.
	source := set.Identity.MaskIP(s.ip)

	var b bytes.Buffer
	// Authentication-Results goes above our own Received, the
	// convention every major MTA follows: a reader walking down from
	// the top meets our verdict before the hop it describes.
	b.Write(extra) // already CRLF-terminated, empty when not screening
	fmt.Fprintf(&b, "Received: from %s (%s)\r\n\tby %s (Verta) with %s",
		s.helo, source, set.Hostname, with)
	// The for clause names the recipient only when there is exactly
	// one: with several, disclosing the full list to each of them
	// would leak the envelope.
	if len(s.rcpts) == 1 {
		fmt.Fprintf(&b, "\r\n\tfor <%s>", s.rcpts[0].addr)
	}
	fmt.Fprintf(&b, ";\r\n\t%s\r\n", time.Now().Format(time.RFC1123Z))
	b.Write(body)
	return b.Bytes()
}

// direction maps the listener mode to a rate-limit direction.
func (s *session) direction() string {
	if s.set().Mode == ModeSubmission {
		return ratelimit.DirOutbound
	}
	return ratelimit.DirInbound
}

// limitValues gathers the attributes the custom rate-limit rules key on
// for the current transaction and one recipient (rcptAddr/rcptDomain may
// be empty at the message stage, where recipients are passed separately).
func (s *session) limitValues(rcptAddr, rcptDomain string) ratelimit.Values {
	sender := s.from
	if s.authed != "" {
		sender = s.authed
	}
	_, sdom, _ := splitAddr(sender)
	return ratelimit.Values{
		IP:              s.ip,
		SenderMailbox:   sender,
		SenderDomain:    sdom,
		Recipient:       rcptAddr,
		RecipientDomain: rcptDomain,
	}
}

// rcptAddrs lists the transaction's recipient addresses.
func (s *session) rcptAddrs() []string {
	out := make([]string, len(s.rcpts))
	for i, r := range s.rcpts {
		out[i] = r.addr
	}
	return out
}

// splitRcptAddr returns a recipient's address and its domain, the shape
// the governor's message check expects.
func splitRcptAddr(r string) (addr, domain string) {
	_, d, _ := splitAddr(r)
	return r, d
}

// splitAddr separates local part and lowercased domain.
func splitAddr(email string) (local, domain string, ok bool) {
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 {
		return "", "", false
	}
	return email[:at], strings.ToLower(email[at+1:]), true
}

// ensureCRLF rewrites every bare LF as CRLF, leaving existing CRLF
// untouched, so a stored message is in the canonical RFC 5322 line
// ending. The common case (no bare LF) allocates nothing.
func ensureCRLF(data []byte) []byte {
	bare := false
	for i := 0; i < len(data); i++ {
		if data[i] == '\n' && (i == 0 || data[i-1] != '\r') {
			bare = true
			break
		}
	}
	if !bare {
		return data
	}
	out := make([]byte, 0, len(data)+len(data)/32)
	for i := 0; i < len(data); i++ {
		if data[i] == '\n' && (i == 0 || data[i-1] != '\r') {
			out = append(out, '\r')
		}
		out = append(out, data[i])
	}
	return out
}

// maySendAs applies the backend's send_as policy for the authenticated
// user; without one, only the user's own address is allowed.
func (s *session) maySendAs(addr string) bool {
	if addr == s.authed {
		return true
	}
	if f := s.srv.backend.MaySendAs; f != nil {
		return f(s.authed, addr)
	}
	return false
}

// missingFrom is checkHeaderFrom's answer for a message with no From
// header at all.
const missingFrom = "<missing>"

// checkHeaderFrom reads the From header of a submitted message and
// returns its addresses, or the first one the user may not use. A From
// that does not parse is refused (returned as bad); a message with no
// From at all returns missingFrom.
func (s *session) checkHeaderFrom(body []byte) (addrs []string, bad string) {
	raw := mailhdr.Get(body, "From")
	if raw == "" {
		return nil, missingFrom
	}
	list, err := mail.ParseAddressList(raw)
	if err != nil || len(list) == 0 {
		return nil, raw
	}
	for _, a := range list {
		addr := strings.ToLower(a.Address)
		if !s.maySendAs(addr) {
			return nil, addr
		}
		addrs = append(addrs, addr)
	}
	return addrs, ""
}
