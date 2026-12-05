// Package report summarizes verta's logs over a time window: what went
// out and to whom, what came in, and the security and admin events that
// need a human. It reads the JSON log files (rotated and gzipped ones
// included), so it works on a stopped daemon and on copied logs alike.
// `verta --report`, run from cron and mailed, replaces grepping with jq.
package report

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// maxListed bounds each list of individual events in the report.
const maxListed = 20

// Event is one noteworthy log line, kept whole for the report.
type Event struct {
	Time   time.Time         `json:"time"`
	Fields map[string]string `json:"fields"`
}

// Count is a key with a number, for the top-N tables.
type Count struct {
	Key string `json:"key"`
	N   int    `json:"n"`
}

// Sender is one sender's outbound tally.
type Sender struct {
	From      string `json:"from"`
	Delivered int    `json:"delivered"`
	Deferred  int    `json:"deferred"`
	Bounced   int    `json:"bounced"`
}

// Refusal groups failed deliveries by destination domain.
type Refusal struct {
	Domain    string `json:"domain"`
	N         int    `json:"n"`
	LastReply string `json:"last_reply"`
	lastAt    time.Time
}

// Report is the summary of one window.
type Report struct {
	From  time.Time `json:"from"`
	To    time.Time `json:"to"`
	Lines int       `json:"lines"`

	Delivered int       `json:"delivered"`
	Deferred  int       `json:"deferred"`
	Bounced   int       `json:"bounced"`
	Paced     int       `json:"paced"`
	Senders   []Sender  `json:"senders"`
	Refusals  []Refusal `json:"refusals"`

	Received    int `json:"received"`
	Submitted   int `json:"submitted"`
	Rejected    int `json:"rejected"`
	Quarantined int `json:"quarantined"`
	RelayDenied int `json:"relay_denied"`
	OverQuota   int `json:"over_quota"`

	AuthOK         int     `json:"auth_ok"`
	AuthFailed     int     `json:"auth_failed"`
	AuthFailedIPs  []Count `json:"auth_failed_ips"`
	Locked         []Event `json:"locked"`
	NewNetworks    []Event `json:"new_networks"`
	Anomalies      []Event `json:"anomalies"`
	SenderMismatch int     `json:"sender_mismatch"`

	APICalls      []Count `json:"api_calls"` // by key_id
	APIAuthFailed int     `json:"api_auth_failed"`
	Reloads       []Event `json:"reloads"`

	Errors []Count `json:"errors"` // ERROR lines by message
}

// Build reads every verta.log* and delivery.log* file in dir and
// summarizes the lines from since to now.
func Build(dir string, since, now time.Time) (*Report, error) {
	var files []string
	for _, pat := range []string{"verta.log*", "delivery.log*"} {
		m, err := filepath.Glob(filepath.Join(dir, pat))
		if err != nil {
			return nil, err
		}
		files = append(files, m...)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no log files in %s", dir)
	}
	a := newAcc()
	r := &Report{From: since, To: now}
	for _, f := range files {
		if err := a.readFile(f, since, now, r); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
	}
	a.finish(r)
	return r, nil
}

type acc struct {
	senders  map[string]*Sender
	refusals map[string]*Refusal
	authIPs  map[string]int
	api      map[string]int
	errors   map[string]int
}

func newAcc() *acc {
	return &acc{
		senders:  map[string]*Sender{},
		refusals: map[string]*Refusal{},
		authIPs:  map[string]int{},
		api:      map[string]int{},
		errors:   map[string]int{},
	}
}

func (a *acc) readFile(path string, since, now time.Time, r *Report) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var src io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer gz.Close()
		src = gz
	}
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		var rec map[string]any
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			continue
		}
		ts, _ := rec["time"].(string)
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil || t.Before(since) || t.After(now) {
			continue
		}
		r.Lines++
		a.add(t, rec, r)
	}
	return sc.Err()
}

func str(rec map[string]any, k string) string {
	switch v := rec[k].(type) {
	case string:
		return v
	case nil:
		return ""
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func event(t time.Time, rec map[string]any, keys ...string) Event {
	f := map[string]string{}
	for _, k := range keys {
		if v := str(rec, k); v != "" && v != "null" {
			f[k] = v
		}
	}
	return Event{Time: t, Fields: f}
}

func appendCapped(list []Event, e Event) []Event {
	if len(list) >= maxListed {
		return list
	}
	return append(list, e)
}

func (a *acc) sender(from string) *Sender {
	if from == "" {
		from = "<>"
	}
	s := a.senders[from]
	if s == nil {
		s = &Sender{From: from}
		a.senders[from] = s
	}
	return s
}

func (a *acc) refusal(t time.Time, rcpt string, rec map[string]any) {
	domain := rcpt
	if i := strings.LastIndexByte(rcpt, '@'); i >= 0 {
		domain = rcpt[i+1:]
	}
	f := a.refusals[domain]
	if f == nil {
		f = &Refusal{Domain: domain}
		a.refusals[domain] = f
	}
	f.N++
	if t.Before(f.lastAt) {
		return // files are not read in time order: keep the latest reply
	}
	f.lastAt = t
	reply := str(rec, "reply")
	if code := str(rec, "reply_code"); code != "" {
		reply = code + " " + reply
	}
	if reply == "" {
		reply = str(rec, "error")
	}
	if len(reply) > 100 {
		reply = reply[:100] + "…"
	}
	f.LastReply = reply
}

func (a *acc) add(t time.Time, rec map[string]any, r *Report) {
	if str(rec, "level") == "ERROR" {
		a.errors[str(rec, "msg")]++
	}
	switch str(rec, "event") {
	case "message_out":
		r.Delivered++
		a.sender(str(rec, "from")).Delivered++
	case "defer":
		r.Deferred++
		a.sender(str(rec, "from")).Deferred++
		a.refusal(t, str(rec, "rcpt"), rec)
	case "bounce":
		r.Bounced++
		a.sender(str(rec, "from")).Bounced++
		a.refusal(t, str(rec, "rcpt"), rec)
	case "throttle":
		r.Paced++
	case "message_in":
		r.Received++
	case "message_submitted":
		r.Submitted++
	case "policy_reject":
		r.Rejected++
	case "policy_quarantine":
		r.Quarantined++
	case "relay_denied":
		r.RelayDenied++
	case "over_quota":
		r.OverQuota++
	case "auth_ok":
		r.AuthOK++
	case "auth_failed":
		r.AuthFailed++
		a.authIPs[str(rec, "ip")]++
	case "auth_locked":
		r.Locked = appendCapped(r.Locked, event(t, rec, "protocol", "user", "ip"))
	case "auth_new_network":
		r.NewNetworks = appendCapped(r.NewNetworks, event(t, rec, "protocol", "user", "ip", "network"))
	case "outbound_anomaly":
		r.Anomalies = appendCapped(r.Anomalies, event(t, rec, "subject", "last_hour", "usual_per_hour"))
	case "sender_mismatch":
		r.SenderMismatch++
	case "api_call":
		a.api[str(rec, "key_id")]++
	case "api_auth_failed":
		r.APIAuthFailed++
	case "config_reload":
		r.Reloads = appendCapped(r.Reloads, event(t, rec, "source", "added", "removed", "changed"))
	}
}

func top(m map[string]int, n int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func (a *acc) finish(r *Report) {
	for _, s := range a.senders {
		r.Senders = append(r.Senders, *s)
	}
	sort.Slice(r.Senders, func(i, j int) bool {
		ti := r.Senders[i].Delivered + r.Senders[i].Deferred + r.Senders[i].Bounced
		tj := r.Senders[j].Delivered + r.Senders[j].Deferred + r.Senders[j].Bounced
		if ti != tj {
			return ti > tj
		}
		return r.Senders[i].From < r.Senders[j].From
	})
	if len(r.Senders) > 10 {
		r.Senders = r.Senders[:10]
	}
	for _, f := range a.refusals {
		r.Refusals = append(r.Refusals, *f)
	}
	sort.Slice(r.Refusals, func(i, j int) bool {
		if r.Refusals[i].N != r.Refusals[j].N {
			return r.Refusals[i].N > r.Refusals[j].N
		}
		return r.Refusals[i].Domain < r.Refusals[j].Domain
	})
	if len(r.Refusals) > 10 {
		r.Refusals = r.Refusals[:10]
	}
	r.AuthFailedIPs = top(a.authIPs, 5)
	r.APICalls = top(a.api, 10)
	r.Errors = top(a.errors, 10)
	for _, list := range [][]Event{r.Locked, r.NewNetworks, r.Anomalies, r.Reloads} {
		sort.Slice(list, func(i, j int) bool { return list[i].Time.Before(list[j].Time) })
	}
}

// Attention reports whether anything in the window needs a human:
// the report's subject line and exit code follow it.
func (r *Report) Attention() bool {
	return len(r.Anomalies) > 0 || len(r.NewNetworks) > 0 || len(r.Locked) > 0 || len(r.Errors) > 0
}

// Print writes the report as plain text, ready for a cron mail.
func (r *Report) Print(w io.Writer, hostname string) {
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	p("verta report for %s", hostname)
	p("%s -> %s (%d log lines)", r.From.Local().Format("2006-01-02 15:04"), r.To.Local().Format("2006-01-02 15:04"), r.Lines)

	p("")
	if !r.Attention() {
		p("Nothing needs attention.")
	} else {
		p("NEEDS ATTENTION")
		for _, e := range r.Anomalies {
			p("  outbound anomaly   %s  %s sent %s in an hour (usual %s/h)", hhmm(e.Time), e.Fields["subject"], e.Fields["last_hour"], e.Fields["usual_per_hour"])
		}
		for _, e := range r.NewNetworks {
			p("  new login network  %s  %s from %s via %s", hhmm(e.Time), e.Fields["user"], e.Fields["ip"], e.Fields["protocol"])
		}
		for _, e := range r.Locked {
			p("  account locked     %s  %s after failures from %s", hhmm(e.Time), e.Fields["user"], e.Fields["ip"])
		}
		for _, c := range r.Errors {
			p("  errors             %d x %s", c.N, c.Key)
		}
	}

	p("")
	p("OUTBOUND")
	p("  delivered %d   deferred %d   bounced %d   paced %d", r.Delivered, r.Deferred, r.Bounced, r.Paced)
	if len(r.Senders) > 0 {
		p("  %-40s %9s %9s %9s", "sender", "delivered", "deferred", "bounced")
		for _, s := range r.Senders {
			p("  %-40s %9d %9d %9d", s.From, s.Delivered, s.Deferred, s.Bounced)
		}
	}
	if len(r.Refusals) > 0 {
		p("  refusals by destination:")
		for _, f := range r.Refusals {
			p("    %-30s %5d  last: %s", f.Domain, f.N, f.LastReply)
		}
	}

	p("")
	p("INBOUND")
	p("  received %d   submitted %d   rejected %d   quarantined %d   relay denied %d   over quota %d",
		r.Received, r.Submitted, r.Rejected, r.Quarantined, r.RelayDenied, r.OverQuota)

	p("")
	p("AUTHENTICATION")
	p("  logins %d   failed %d   sender mismatch %d", r.AuthOK, r.AuthFailed, r.SenderMismatch)
	for _, c := range r.AuthFailedIPs {
		p("    %-40s %5d failed", c.Key, c.N)
	}

	if len(r.APICalls) > 0 || r.APIAuthFailed > 0 || len(r.Reloads) > 0 {
		p("")
		p("ADMINISTRATION")
		for _, c := range r.APICalls {
			p("  api key %s: %d calls", c.Key, c.N)
		}
		if r.APIAuthFailed > 0 {
			p("  api authentication failures: %d", r.APIAuthFailed)
		}
		for _, e := range r.Reloads {
			what := strings.TrimSpace(strings.Join([]string{
				label("changed", e.Fields["changed"]), label("added", e.Fields["added"]), label("removed", e.Fields["removed"]),
			}, " "))
			if what == "" {
				what = "no file changed"
			}
			p("  reload %s via %s: %s", hhmm(e.Time), e.Fields["source"], what)
		}
	}
}

func hhmm(t time.Time) string { return t.Local().Format("01-02 15:04") }

// label renders a JSON list field ("[\"a\",\"b\"]") as "name: a, b".
func label(name, list string) string {
	var items []string
	if json.Unmarshal([]byte(list), &items) != nil || len(items) == 0 {
		return ""
	}
	for i, it := range items {
		items[i] = filepath.Base(it)
	}
	return name + ": " + strings.Join(items, ", ")
}
