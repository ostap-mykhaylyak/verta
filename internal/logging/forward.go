package logging

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"sync"
	"time"
)

// forwardQueue bounds the lines waiting for the collector. When it is
// full, new lines are dropped (and counted), never waited on: mail
// handling must not slow down because a log collector is.
const forwardQueue = 10000

// Forwarder copies log lines to a remote syslog collector (RFC 5424
// messages; the JSON line is the message body). The local files stay
// the primary record: forwarding is a copy that survives a compromised
// or wiped server.
//
// Transports: udp://host:port (one datagram per line), tcp://host:port
// and tls://host:port (octet-counted framing, RFC 6587 / RFC 5425).
// Logs carry mail addresses and client IPs: outside a private network,
// use tls.
type Forwarder struct {
	scheme, addr string
	hostname     string
	tlsConfig    *tls.Config

	lines chan line
	stop  chan struct{}
	done  chan struct{}

	mu      sync.Mutex
	dropped int // lines lost since the last successful send
}

type line struct {
	stream string
	data   []byte
}

// ParseForward validates a forward target ("udp://h:514", "tcp://h:514",
// "tls://h:6514").
func ParseForward(target string) (scheme, addr string, err error) {
	u, err := url.Parse(target)
	if err != nil {
		return "", "", fmt.Errorf("log.forward: %w", err)
	}
	switch u.Scheme {
	case "udp", "tcp", "tls":
	default:
		return "", "", fmt.Errorf("log.forward: scheme must be udp, tcp or tls, got %q", u.Scheme)
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil || u.Path != "" {
		return "", "", fmt.Errorf("log.forward: want %s://host:port, got %q", u.Scheme, target)
	}
	return u.Scheme, u.Host, nil
}

// NewForwarder starts forwarding to target. hostname is the HOSTNAME
// field of every message: the server's public name, never a container
// name.
func NewForwarder(target, hostname string) (*Forwarder, error) {
	scheme, addr, err := ParseForward(target)
	if err != nil {
		return nil, err
	}
	f := &Forwarder{
		scheme: scheme, addr: addr, hostname: hostname,
		lines: make(chan line, forwardQueue),
		stop:  make(chan struct{}),
		done:  make(chan struct{}),
	}
	if scheme == "tls" {
		host, _, _ := net.SplitHostPort(addr)
		f.tlsConfig = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	}
	go f.run()
	return f, nil
}

// writer returns an io.Writer that forwards each write (one slog
// record) as one message tagged with stream.
func (f *Forwarder) writer(stream string) *streamWriter {
	return &streamWriter{f: f, stream: stream}
}

type streamWriter struct {
	f      *Forwarder
	stream string
}

func (w *streamWriter) Write(p []byte) (int, error) {
	data := append([]byte(nil), bytes.TrimRight(p, "\n")...)
	select {
	case w.f.lines <- line{w.stream, data}:
	default:
		w.f.mu.Lock()
		w.f.dropped++
		w.f.mu.Unlock()
	}
	return len(p), nil // never fail the local write
}

// Close sends what is queued (best effort, bounded) and stops.
func (f *Forwarder) Close() {
	close(f.stop)
	select {
	case <-f.done:
	case <-time.After(5 * time.Second):
	}
}

func (f *Forwarder) run() {
	defer close(f.done)
	var conn net.Conn
	backoff := time.Second
	var retryAt time.Time

	send := func(l line) {
		if conn == nil {
			if time.Now().Before(retryAt) {
				f.drop()
				return
			}
			c, err := f.dial()
			if err != nil {
				retryAt = time.Now().Add(backoff)
				backoff = min(backoff*2, 30*time.Second)
				f.drop()
				return
			}
			conn, backoff = c, time.Second
		}
		// After a gap, tell the collector how many lines it missed
		// before resuming, so the hole in the remote copy is explicit.
		msgs := [][]byte{}
		gap := f.takeDropped()
		if gap > 0 {
			note := fmt.Sprintf(`{"level":"WARN","msg":"log forwarding gap","event":"log_forward_gap","dropped":%d}`, gap)
			msgs = append(msgs, f.format("service", []byte(note)))
		}
		msgs = append(msgs, f.format(l.stream, l.data))
		for i, m := range msgs {
			conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Write(f.frame(m)); err != nil {
				conn.Close()
				conn = nil
				retryAt = time.Now().Add(backoff)
				lost := 1 // this line
				if gap > 0 && i == 0 {
					lost += gap // the gap note did not get through either
				}
				f.mu.Lock()
				f.dropped += lost
				f.mu.Unlock()
				return
			}
		}
	}

	for {
		select {
		case l := <-f.lines:
			send(l)
		case <-f.stop:
			for {
				select {
				case l := <-f.lines:
					send(l)
				default:
					if conn != nil {
						conn.Close()
					}
					return
				}
			}
		}
	}
}

func (f *Forwarder) drop() {
	f.mu.Lock()
	f.dropped++
	f.mu.Unlock()
}

func (f *Forwarder) takeDropped() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.dropped
	f.dropped = 0
	return n
}

func (f *Forwarder) dial() (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	switch f.scheme {
	case "udp":
		return d.Dial("udp", f.addr)
	case "tls":
		return tls.DialWithDialer(&d, "tcp", f.addr, f.tlsConfig)
	default:
		return d.Dial("tcp", f.addr)
	}
}

// frame applies the transport framing: none for UDP (one datagram per
// message), octet counting for stream transports.
func (f *Forwarder) frame(msg []byte) []byte {
	if f.scheme == "udp" {
		return msg
	}
	return append([]byte(fmt.Sprintf("%d ", len(msg))), msg...)
}

// format builds one RFC 5424 message: facility mail, severity from the
// record's level, APP-NAME verta, MSGID the stream (service, delivery).
func (f *Forwarder) format(stream string, data []byte) []byte {
	const facilityMail = 2
	pri := facilityMail*8 + severity(data)
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	host := f.hostname
	if host == "" {
		host = "-"
	}
	return []byte(fmt.Sprintf("<%d>1 %s %s verta - %s - %s", pri, ts, host, stream, data))
}

// severity maps the slog level in a JSON record to a syslog severity.
func severity(data []byte) int {
	switch {
	case bytes.Contains(data, []byte(`"level":"ERROR"`)):
		return 3
	case bytes.Contains(data, []byte(`"level":"WARN"`)):
		return 4
	case bytes.Contains(data, []byte(`"level":"DEBUG"`)):
		return 7
	default:
		return 6 // info
	}
}

// peekDropped reports the lines currently counted as lost (tests).
func (f *Forwarder) peekDropped() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dropped
}
