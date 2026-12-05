// Package anomaly watches for the two signals that most often mean a
// stolen account: a sudden jump in outbound volume, and a login from a
// network the account has never used. It only writes events to the
// service log (outbound_anomaly, auth_new_network): it never blocks.
// Blocking stays with rate limits and reputation, where a false alarm
// is configured, not guessed.
//
// Volume is judged against each account's own habits: the last hour is
// compared with an exponentially weighted hourly average, so a shop that
// always sends 200 mails an hour is quiet while a mailbox that usually
// sends five raises an event at fifty.
//
// State (hourly averages and known networks) is persisted, so a restart
// neither forgets the baselines nor re-learns every network silently.
package anomaly

import (
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	slotLen  = 5 * time.Minute
	slots    = 12 // one hour of slots
	cooldown = time.Hour

	// alpha weighs each completed slot in the hourly average: about one
	// day of memory (288 slots).
	alpha = 1.0 / 288

	// maxNetworks bounds the networks remembered per account; the least
	// recently seen is forgotten first.
	maxNetworks = 50
)

// Config tunes the detector.
type Config struct {
	// MinPerHour is the floor below which volume never alerts.
	MinPerHour int
	// Factor is how many times its usual hourly rate an account must
	// send in the last hour to alert.
	Factor float64
	// NewNetwork enables the login-from-new-network event.
	NewNetwork bool
}

// counter tracks one sender's volume: the last hour in 5-minute
// buckets, and its long-run hourly average.
type counter struct {
	Slot     int64      `json:"slot"`
	Buckets  [slots]int `json:"buckets"`
	Baseline float64    `json:"baseline"` // messages per hour
	Alerted  time.Time  `json:"alerted,omitempty"`
}

// advance moves the window to slot, folding every completed slot into
// the baseline (idle slots count as zero).
func (c *counter) advance(slot int64) {
	if c.Slot == 0 {
		c.Slot = slot
		return
	}
	if slot <= c.Slot {
		return
	}
	done := float64(c.Buckets[c.Slot%slots] * slots) // hourly rate of the slot just closed
	c.Baseline += alpha * (done - c.Baseline)
	if idle := slot - c.Slot - 1; idle > 0 {
		c.Baseline *= math.Pow(1-alpha, float64(idle))
	}
	if slot-c.Slot >= slots {
		c.Buckets = [slots]int{}
	} else {
		for s := c.Slot + 1; s <= slot; s++ {
			c.Buckets[s%slots] = 0
		}
	}
	c.Slot = slot
}

func (c *counter) lastHour() int {
	n := 0
	for _, b := range c.Buckets {
		n += b
	}
	return n
}

type state struct {
	Counters map[string]*counter             `json:"counters"`
	Networks map[string]map[string]time.Time `json:"networks"` // user -> network -> last seen
}

// Detector is safe for concurrent use.
type Detector struct {
	mu    sync.Mutex
	cfg   Config
	log   *slog.Logger
	path  string
	st    state
	dirty bool
	now   func() time.Time
}

// Open loads the state at path ("" keeps it in memory only). A missing
// file starts empty; an unreadable one is an error, and the caller may
// fall back to Open("").
func Open(path string, cfg Config, log *slog.Logger) (*Detector, error) {
	d := &Detector{
		cfg: cfg, log: log, path: path, now: time.Now,
		st: state{Counters: map[string]*counter{}, Networks: map[string]map[string]time.Time{}},
	}
	if path == "" {
		return d, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return d, err
	}
	if err := json.Unmarshal(b, &d.st); err != nil {
		return d, err
	}
	if d.st.Counters == nil {
		d.st.Counters = map[string]*counter{}
	}
	if d.st.Networks == nil {
		d.st.Networks = map[string]map[string]time.Time{}
	}
	return d, nil
}

// SetConfig swaps the thresholds (config reload).
func (d *Detector) SetConfig(cfg Config) {
	d.mu.Lock()
	d.cfg = cfg
	d.mu.Unlock()
}

// Sent records n outbound envelopes (one per remote recipient: what
// the network and the receivers count) for a mailbox and its domain,
// and logs outbound_anomaly when either is far above its usual rate.
func (d *Detector) Sent(user, domain string, n int) {
	if n <= 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	slot := now.Unix() / int64(slotLen/time.Second)
	d.count("user:"+user, n, slot, now)
	if domain != "" {
		d.count("domain:"+domain, n, slot, now)
	}
}

func (d *Detector) count(key string, add int, slot int64, now time.Time) {
	c := d.st.Counters[key]
	if c == nil {
		c = &counter{}
		d.st.Counters[key] = c
	}
	c.advance(slot)
	c.Buckets[slot%slots] += add
	d.dirty = true

	if d.cfg.MinPerHour <= 0 || d.cfg.Factor <= 0 {
		return
	}
	n := c.lastHour()
	limit := math.Max(float64(d.cfg.MinPerHour), d.cfg.Factor*c.Baseline)
	if float64(n) < limit || now.Sub(c.Alerted) < cooldown {
		return
	}
	c.Alerted = now
	d.log.Warn("outbound volume anomaly",
		"event", "outbound_anomaly", "subject", key,
		"last_hour", n, "usual_per_hour", math.Round(c.Baseline*10)/10,
		"threshold", int(math.Ceil(limit)))
}

// Login records a successful authentication and logs auth_new_network
// when it comes from a network the account has not used before.
// Private and loopback addresses (a webmail on the internal network)
// are ignored. The very first login of an account only teaches: with
// nothing known there is nothing to compare against.
func (d *Detector) Login(user, ip, protocol string) {
	network, ok := networkOf(ip)
	if !ok {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	known := d.st.Networks[user]
	if known == nil {
		known = map[string]time.Time{}
		d.st.Networks[user] = known
	}
	if _, seen := known[network]; !seen && len(known) > 0 && d.cfg.NewNetwork {
		d.log.Warn("login from a new network",
			"event", "auth_new_network", "protocol", protocol,
			"user", user, "ip", ip, "network", network, "known_networks", len(known))
	}
	known[network] = now
	d.dirty = true
	if len(known) > maxNetworks {
		forgetOldest(known, len(known)-maxNetworks)
	}
}

// networkOf maps an address to its /24 (IPv4) or /48 (IPv6) network:
// a dynamic home or mobile address moves within one, so the same user
// on the same provider is not "new" every day.
func networkOf(ip string) (string, bool) {
	a := net.ParseIP(ip)
	if a == nil || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
		return "", false
	}
	if v4 := a.To4(); v4 != nil {
		return (&net.IPNet{IP: v4.Mask(net.CIDRMask(24, 32)), Mask: net.CIDRMask(24, 32)}).String(), true
	}
	return (&net.IPNet{IP: a.Mask(net.CIDRMask(48, 128)), Mask: net.CIDRMask(48, 128)}).String(), true
}

func forgetOldest(m map[string]time.Time, n int) {
	type kv struct {
		k string
		t time.Time
	}
	all := make([]kv, 0, len(m))
	for k, t := range m {
		all = append(all, kv{k, t})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	for _, e := range all[:n] {
		delete(m, e.k)
	}
}

// Save persists the state if it changed (tmp + rename).
func (d *Detector) Save() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.dirty || d.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(d.path), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(d.st)
	if err != nil {
		return err
	}
	tmp := d.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, d.path); err != nil {
		os.Remove(tmp)
		return err
	}
	d.dirty = false
	return nil
}
