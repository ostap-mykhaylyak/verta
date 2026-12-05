package queue

import (
	stdtls "crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"net/textproto"
	"sort"
	"time"
)

// SMTPTransport delivers envelopes to the recipient domain's MX
// hosts. TLS is opportunistic (like Postfix "may"): STARTTLS is used
// when offered, without certificate validation — strict validation
// needs MTA-STS/DANE, which arrive in a later milestone. A refused
// STARTTLS falls back to the next MX.
type SMTPTransport struct {
	// Hostname is our EHLO identity (the public server hostname).
	Hostname string
	// Port overrides the destination port (default 25; tests).
	Port int
	// LookupMX overrides MX resolution (tests). Returns hosts in
	// preference order.
	LookupMX func(domain string) ([]string, error)
	// Timeout bounds dial and per-command waits.
	Timeout time.Duration
}

func (t *SMTPTransport) port() int {
	if t.Port != 0 {
		return t.Port
	}
	return 25
}

func (t *SMTPTransport) timeout() time.Duration {
	if t.Timeout != 0 {
		return t.Timeout
	}
	return 2 * time.Minute
}

// mxHosts resolves the delivery targets for a domain: its MX records
// by preference or, per RFC 5321, the domain itself when none exist.
func (t *SMTPTransport) mxHosts(domain string) ([]string, error) {
	if t.LookupMX != nil {
		return t.LookupMX(domain)
	}
	mxs, err := net.LookupMX(domain)
	if err != nil || len(mxs) == 0 {
		// Implicit MX: fall back to the domain's A/AAAA.
		return []string{domain}, nil
	}
	sort.Slice(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })
	hosts := make([]string, len(mxs))
	for i, mx := range mxs {
		hosts[i] = trimDot(mx.Host)
	}
	return hosts, nil
}

func trimDot(h string) string {
	if len(h) > 0 && h[len(h)-1] == '.' {
		return h[:len(h)-1]
	}
	return h
}

// Deliver implements Transport: try each MX in order, from the given
// source (bind IP and EHLO name), stopping at the first success or
// permanent refusal. The Reply is the answer of the last host tried.
func (t *SMTPTransport) Deliver(e *Envelope, bind, helo string) (Reply, error) {
	hosts, err := t.mxHosts(e.Domain)
	if err != nil {
		return Reply{}, fmt.Errorf("mx lookup %s: %w", e.Domain, err)
	}
	var last Reply
	var lastErr error = fmt.Errorf("no MX hosts for %s", e.Domain)
	for _, h := range hosts {
		r, err := t.trySend(h, e, bind, helo)
		if err == nil {
			return r, nil
		}
		var perm *PermanentError
		if errors.As(err, &perm) {
			return r, err // definitive answer from the responsible MX
		}
		last, lastErr = r, err
	}
	return last, lastErr
}

// trySend runs one SMTP transaction against one host, binding bind (when
// set) and announcing helo (or the default hostname). The returned Reply
// carries the host and, when the server answered, its final reply: the
// acceptance after DATA, or the reply that refused the transaction.
func (t *SMTPTransport) trySend(host string, e *Envelope, bind, helo string) (Reply, error) {
	r := Reply{MX: host}
	ehlo := t.Hostname
	if helo != "" {
		ehlo = helo
	}
	dialer := net.Dialer{Timeout: t.timeout()}
	if bind != "" {
		if ip := net.ParseIP(bind); ip != nil {
			dialer.LocalAddr = &net.TCPAddr{IP: ip}
		}
	}

	conn, err := dialer.Dial("tcp", net.JoinHostPort(host, fmt.Sprint(t.port())))
	if err != nil {
		return r, err
	}
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		r.IP = a.IP.String()
	}
	conn.SetDeadline(time.Now().Add(t.timeout()))

	// fail records the server's reply (when the error is one) and maps
	// it to permanent/transient.
	fail := func(err error) (Reply, error) {
		var tperr *textproto.Error
		if errors.As(err, &tperr) {
			r.Code, r.Text = tperr.Code, tperr.Msg
		}
		return r, classify(err)
	}

	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return fail(err)
	}
	defer c.Close()

	if err := c.Hello(ehlo); err != nil {
		return fail(err)
	}
	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&stdtls.Config{ServerName: host, InsecureSkipVerify: true}); err != nil {
			return fail(err)
		}
		r.TLS = true
	}
	if err := c.Mail(e.From); err != nil {
		return fail(err)
	}
	if err := c.Rcpt(e.Rcpt); err != nil {
		return fail(err)
	}
	code, text, err := sendData(c, e.Data)
	if err != nil {
		return fail(err)
	}
	r.Code, r.Text = code, text
	// The message is accepted once DATA is answered 250: a failed QUIT
	// must not turn it into a retry, which would deliver it twice.
	c.Quit()
	return r, nil
}

// sendData runs the DATA phase like smtp.Client.Data, but keeps the
// server's final reply (net/smtp discards it), which typically carries
// the remote queue ID: "250 2.0.0 Ok: queued as 4Xyz".
func sendData(c *smtp.Client, body []byte) (int, string, error) {
	id, err := c.Text.Cmd("DATA")
	if err != nil {
		return 0, "", err
	}
	c.Text.StartResponse(id)
	_, _, err = c.Text.ReadResponse(354)
	c.Text.EndResponse(id)
	if err != nil {
		return 0, "", err
	}
	w := c.Text.DotWriter()
	if _, err := w.Write(body); err != nil {
		w.Close()
		return 0, "", err
	}
	if err := w.Close(); err != nil {
		return 0, "", err
	}
	return c.Text.ReadResponse(250)
}

// classify maps SMTP protocol errors: 5xx replies become permanent,
// everything else stays transient.
func classify(err error) error {
	var tperr *textproto.Error
	if errors.As(err, &tperr) && tperr.Code >= 500 && tperr.Code < 600 {
		return &PermanentError{Code: tperr.Code, Msg: tperr.Msg}
	}
	return err
}
