// Package logging provides the JSON log stream of verta.
//
// Observability is reading log files: no dashboard, no rotation logic
// in the binary. Rotation is delegated to logrotate, which sends
// SIGHUP; the daemon then calls Reopen. Every line is JSON (slog),
// unbuffered, so a diagnostic line is on disk the instant it is
// written. High-volume protocol streams may become buffered in later
// milestones; the service stream stays unbuffered by design.
package logging

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
)

// reopenFile is an *os.File that can be reopened in place (logrotate
// hook). Writes are serialized with a mutex so a reopen never races a
// log line.
type reopenFile struct {
	mu   sync.Mutex
	path string
	f    *os.File
}

func openFile(path string) (*reopenFile, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	return &reopenFile{path: path, f: f}, nil
}

func (r *reopenFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.f.Write(p)
}

func (r *reopenFile) Reopen() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	r.f.Close()
	r.f = f
	return nil
}

func (r *reopenFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.f.Close()
}

// Logs bundles the log streams of the daemon.
type Logs struct {
	// Service is the daemon lifecycle and security stream (verta.log).
	Service *slog.Logger
	// Delivery is the outbound mail log (delivery.log): one line per
	// delivery attempt outcome, with the destination server's reply.
	Delivery *slog.Logger

	files []*reopenFile
	fwd   *Forwarder
}

// Options configures Open.
type Options struct {
	// Forward, when set, copies every line to a remote syslog
	// collector: udp://host:port, tcp://host:port or tls://host:port.
	Forward string
	// Hostname is the HOSTNAME field of forwarded messages.
	Hostname string
}

// Open creates dir if needed and opens the streams inside it.
func Open(dir string, opt Options) (*Logs, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	svc, err := openFile(filepath.Join(dir, "verta.log"))
	if err != nil {
		return nil, err
	}
	dlv, err := openFile(filepath.Join(dir, "delivery.log"))
	if err != nil {
		svc.Close()
		return nil, err
	}
	l := &Logs{files: []*reopenFile{svc, dlv}}
	var svcW, dlvW io.Writer = svc, dlv
	if opt.Forward != "" {
		fwd, err := NewForwarder(opt.Forward, opt.Hostname)
		if err != nil {
			svc.Close()
			dlv.Close()
			return nil, err
		}
		l.fwd = fwd
		svcW = io.MultiWriter(svc, fwd.writer("service"))
		dlvW = io.MultiWriter(dlv, fwd.writer("delivery"))
	}
	l.Service = slog.New(slog.NewJSONHandler(svcW, nil))
	l.Delivery = slog.New(slog.NewJSONHandler(dlvW, nil))
	return l, nil
}

// OpenWriter builds Logs on an arbitrary writer (tests, foreground):
// every stream goes to w.
func OpenWriter(w io.Writer) *Logs {
	l := slog.New(slog.NewJSONHandler(w, nil))
	return &Logs{Service: l, Delivery: l}
}

// Reopen closes and reopens every file stream (logrotate via SIGHUP).
// Every file is attempted; the first error is returned.
func (l *Logs) Reopen() error {
	var first error
	for _, f := range l.files {
		if err := f.Reopen(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Close stops forwarding (flushing what is queued) and closes every
// file stream.
func (l *Logs) Close() error {
	if l.fwd != nil {
		l.fwd.Close()
	}
	var first error
	for _, f := range l.files {
		if err := f.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// NewSessionID returns a short random identifier for one client
// connection. Every log line of that connection carries it as
// session_id, so a whole SMTP, IMAP or POP3 conversation can be pulled
// out of the log with one search.
func NewSessionID() string {
	var b [6]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
