package queue

import (
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ostap-mykhaylyak/verta/internal/pace"
	"github.com/ostap-mykhaylyak/verta/internal/storage"
)

// PermanentError is a definitive SMTP failure (5xx): no retry, the
// message bounces immediately.
type PermanentError struct {
	Code int
	Msg  string
}

func (e *PermanentError) Error() string {
	return fmt.Sprintf("permanent failure %d: %s", e.Code, e.Msg)
}

// Reply is what the destination said about one delivery attempt: the
// MX that answered and its final SMTP reply. Code is 0 when no reply
// was read (DNS failure, refused connection, timeout).
type Reply struct {
	MX   string // MX host name tried
	IP   string // its address, once connected
	TLS  bool   // STARTTLS was negotiated
	Code int    // SMTP reply code
	Text string // reply text as sent, e.g. "2.0.0 Ok: queued as 4Xyz"
}

// Transport delivers one envelope to its destination from the given
// source (bind IP and EHLO name, empty for the defaults). A nil error
// means delivered; a *PermanentError bounces; anything else retries.
// The Reply is filled as far as the attempt got, success or not.
type Transport interface {
	Deliver(e *Envelope, bind, helo string) (Reply, error)
}

// Counters is the subset of stats the scheduler updates. A nil
// pointer disables counting.
type Counters interface {
	IncDelivered()
	IncBounced()
	IncDeferred()
}

// Scheduler drains the queue: due envelopes are delivered, transient
// failures are retried with exponential backoff, permanent failures
// and exhausted retries bounce back to the sender (RFC 3464).
type Scheduler struct {
	q           *Queue
	t           Transport
	bounce      func(e *Envelope, reason string)
	log         *slog.Logger
	dlog        *slog.Logger
	maxAttempts int
	interval    time.Duration
	counters    Counters
	throttle    *pace.Throttle
	egress      func(from, dest string) (bind, helo string)
}

// SetDeliveryLog sends the per-message delivery events (delivered,
// deferred, bounced, paced) to their own stream. nil keeps them on the
// service log.
func (s *Scheduler) SetDeliveryLog(l *slog.Logger) { s.dlog = l }

func (s *Scheduler) deliveryLog() *slog.Logger {
	if s.dlog != nil {
		return s.dlog
	}
	return s.log
}

// replyAttrs renders the message ID and a Reply as log attributes,
// omitting what the attempt never reached.
func replyAttrs(e *Envelope, bind string, r Reply) []any {
	var a []any
	if e.MessageID != "" {
		a = append(a, "message_id", e.MessageID)
	}
	if bind != "" {
		a = append(a, "source_ip", bind)
	}
	if r.MX != "" {
		a = append(a, "mx", r.MX)
	}
	if r.IP != "" {
		a = append(a, "mx_ip", r.IP, "tls", r.TLS)
	}
	if r.Code != 0 {
		a = append(a, "reply_code", r.Code, "reply", r.Text)
	}
	return a
}

// SetCounters wires the status counters.
func (s *Scheduler) SetCounters(c Counters) { s.counters = c }

// SetThrottle wires the outbound pacing. nil paces nothing.
func (s *Scheduler) SetThrottle(t *pace.Throttle) { s.throttle = t }

// SetEgress wires outbound source selection: for each envelope it
// returns the local IP to bind and the EHLO name to announce (both
// empty for the OS default and the server hostname). Resolving it here,
// once per delivery, keeps a round-robin pool from advancing twice and
// lets the pacing key on the chosen IP.
func (s *Scheduler) SetEgress(f func(from, dest string) (bind, helo string)) { s.egress = f }

// minWake floors the sleep between passes so pacing a burst of held
// messages cannot spin the loop.
const minWake = 200 * time.Millisecond

func (s *Scheduler) countDelivered() {
	if s.counters != nil {
		s.counters.IncDelivered()
	}
}

func (s *Scheduler) countBounced() {
	if s.counters != nil {
		s.counters.IncBounced()
	}
}

func (s *Scheduler) countDeferred() {
	if s.counters != nil {
		s.counters.IncDeferred()
	}
}

// NewScheduler wires a Scheduler. bounce receives envelopes that
// definitively failed; maxAttempts caps transient retries.
func NewScheduler(q *Queue, t Transport, bounce func(*Envelope, string), maxAttempts int, log *slog.Logger) *Scheduler {
	return &Scheduler{
		q: q, t: t, bounce: bounce, log: log,
		maxAttempts: maxAttempts,
		interval:    30 * time.Second,
	}
}

// Run processes the queue until stop is closed. Between passes it sleeps
// until the next envelope is due (a paced message may be only seconds
// away) or the regular interval elapses, whichever is sooner.
func (s *Scheduler) Run(stop <-chan struct{}) {
	for {
		now := time.Now()
		s.Process(now)

		wake := now.Add(s.interval)
		if e, ok := s.q.Earliest(time.Now()); ok && e.Before(wake) {
			wake = e
		}
		d := time.Until(wake)
		if d < minWake {
			d = minWake
		}
		timer := time.NewTimer(d)
		select {
		case <-stop:
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// Process attempts every due envelope once. Exported for tests and
// for a future "verta queue flush" command.
func (s *Scheduler) Process(now time.Time) {
	due, errs := s.q.Due(now)
	for _, err := range errs {
		s.log.Error("queue scan error", "error", err.Error())
	}
	for _, e := range due {
		s.attempt(e, now)
	}
}

func (s *Scheduler) attempt(e *Envelope, now time.Time) {
	// Resolve the outbound source once: its IP feeds both the pacing key
	// (per-IP limits) and the actual delivery.
	var bind, helo string
	if s.egress != nil {
		bind, helo = s.egress(e.From, e.Domain)
	}

	// Outbound pacing: hold the message if its sender scope or its egress
	// IP is over rate toward this destination. Not a failed attempt — the
	// envelope keeps its attempt count and comes due again once a token
	// frees.
	if s.throttle != nil {
		_, sdom, _ := storage.Split(e.From)
		key := pace.Key{Mailbox: e.From, Domain: sdom, EgressIP: bind, Dest: e.Domain}
		if ok, wait := s.throttle.Reserve(key); !ok {
			e.NextAttempt = now.Add(wait)
			if uerr := s.q.Update(e); uerr != nil {
				s.log.Error("queue update failed", "queue_id", e.ID, "error", uerr.Error())
			}
			s.deliveryLog().Info("delivery paced",
				"event", "throttle", "protocol", "smtp",
				"queue_id", e.ID, "from", e.From, "domain", e.Domain, "next", e.NextAttempt)
			return
		}
	}

	reply, err := s.t.Deliver(e, bind, helo)
	ra := replyAttrs(e, bind, reply)
	dl := s.deliveryLog()
	if err == nil {
		s.countDelivered()
		dl.Info("message delivered", append([]any{
			"event", "message_out", "protocol", "smtp",
			"queue_id", e.ID, "from", e.From, "rcpt", e.Rcpt,
			"attempts", e.Attempts + 1}, ra...)...)
		s.q.Remove(e)
		return
	}

	var perm *PermanentError
	if errors.As(err, &perm) {
		s.countBounced()
		dl.Warn("delivery failed permanently", append([]any{
			"event", "bounce", "protocol", "smtp",
			"queue_id", e.ID, "from", e.From, "rcpt", e.Rcpt,
			"attempts", e.Attempts + 1, "error", err.Error()}, ra...)...)
		s.bounce(e, err.Error())
		s.q.Remove(e)
		return
	}

	e.Attempts++
	e.LastError = err.Error()
	if e.Attempts >= s.maxAttempts {
		s.countBounced()
		dl.Warn("delivery retries exhausted", append([]any{
			"event", "bounce", "protocol", "smtp",
			"queue_id", e.ID, "from", e.From, "rcpt", e.Rcpt,
			"attempts", e.Attempts, "error", err.Error()}, ra...)...)
		s.bounce(e, fmt.Sprintf("giving up after %d attempts; last error: %v", e.Attempts, err))
		s.q.Remove(e)
		return
	}
	e.NextAttempt = now.Add(backoff(e.Attempts))
	if uerr := s.q.Update(e); uerr != nil {
		s.log.Error("queue update failed", "queue_id", e.ID, "error", uerr.Error())
	}
	s.countDeferred()
	dl.Info("delivery deferred", append([]any{
		"event", "defer", "protocol", "smtp",
		"queue_id", e.ID, "from", e.From, "rcpt", e.Rcpt,
		"attempts", e.Attempts, "next", e.NextAttempt, "error", err.Error()}, ra...)...)
}

// backoff returns the exponential retry delay: 1, 2, 4, 8... minutes,
// capped at 4 hours.
func backoff(attempts int) time.Duration {
	if attempts > 9 {
		attempts = 9 // 1min << 8 = 256 min, already beyond the cap
	}
	d := time.Minute << (attempts - 1)
	if d > 4*time.Hour {
		d = 4 * time.Hour
	}
	return d
}
