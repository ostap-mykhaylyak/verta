// Package explain answers "what does verta do with this address?" from
// the configuration alone: how mail to it is routed, which account
// settings apply, and what reaches it from elsewhere. It backs
// `verta --explain` and `verta --test-filter`, so an operator can check
// the layers (mailbox, domain, global, aliases) without reading every
// file and without sending a test message.
package explain

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/ostap-mykhaylyak/verta/internal/config"
	"github.com/ostap-mykhaylyak/verta/internal/filter"
	"github.com/ostap-mykhaylyak/verta/internal/routing"
	"github.com/ostap-mykhaylyak/verta/internal/storage"
	"github.com/ostap-mykhaylyak/verta/internal/vacation"
)

// Report is the explanation of one address.
type Report struct {
	Address string `json:"address"`
	// Kind is mailbox, alias, subaddress, catch_all, unknown or
	// not_hosted.
	Kind         string        `json:"kind"`
	InternalOnly bool          `json:"internal_only,omitempty"`
	Deliver      []Destination `json:"deliver,omitempty"`
	Forward      []string      `json:"forward,omitempty"`
	Account      *Account      `json:"account,omitempty"`
	// ReachedBy lists the other addresses whose mail lands here.
	ReachedBy []string `json:"reached_by,omitempty"`
}

// Destination is one mailbox the address delivers into.
type Destination struct {
	Mailbox string `json:"mailbox"`
	Maildir string `json:"maildir"`
	Tag     string `json:"tag,omitempty"`
	Filters int    `json:"filters"`
}

// Account is what applies to a login.
type Account struct {
	MainPassword bool          `json:"main_password"`
	AppPasswords []AppPassword `json:"app_passwords,omitempty"`
	Disabled     bool          `json:"disabled,omitempty"`
	SendAs       []string      `json:"send_as,omitempty"`
	Vacation     *Vacation     `json:"vacation,omitempty"`
	Quota        string        `json:"quota"`
	DomainQuota  string        `json:"domain_quota"`
	Retention    []string      `json:"retention,omitempty"`
	PlusFolders  bool          `json:"plus_folders,omitempty"`
	Outbound     Outbound      `json:"outbound"`
	Filters      []string      `json:"filters,omitempty"`
	SharedWith   []string      `json:"shared_with,omitempty"`
	CanOpen      []string      `json:"can_open,omitempty"`
}

// AppPassword describes one app password, never its hash.
type AppPassword struct {
	Name      string   `json:"name"`
	Protocols []string `json:"protocols,omitempty"`
	Expires   string   `json:"expires,omitempty"`
	Expired   bool     `json:"expired,omitempty"`
}

// Vacation describes the out-of-office reply.
type Vacation struct {
	Active  bool   `json:"active"`
	From    string `json:"from,omitempty"`
	Until   string `json:"until,omitempty"`
	Subject string `json:"subject,omitempty"`
	Days    int    `json:"days"`
}

// Outbound is the effective sending policy and where each part comes
// from (mailbox, domain or global).
type Outbound struct {
	EgressIP          string `json:"egress_ip,omitempty"`
	EgressFrom        string `json:"egress_from,omitempty"`
	MessagesPerHour   int    `json:"messages_per_hour"`
	RecipientsPerHour int    `json:"recipients_per_hour"`
	RateFrom          string `json:"rate_from"`
}

// probeLocal is a local part no real mailbox has, used to ask where a
// domain's catch-all sends unknown addresses.
const probeLocal = "verta-explain-probe-0"

// Explain builds the report for addr under cfg.
func Explain(cfg *config.Config, addr string, now time.Time) Report {
	addr = strings.ToLower(strings.TrimSpace(addr))
	r := Report{Address: addr}
	local, domain, ok := storage.Split(addr)
	if !ok || !cfg.HasDomain(domain) {
		r.Kind = "not_hosted"
		return r
	}
	d := findDomain(cfg, domain)
	plan := routing.Resolve(cfg, cfg.Forwarding.SRSSecret, addr)
	switch {
	case !plan.Found:
		r.Kind = "unknown"
	case isMailbox(cfg, addr):
		r.Kind = "mailbox"
	case len(d.Aliases[local]) > 0:
		r.Kind = "alias"
	default:
		if _, _, sub := routing.Subaddress(local, cfg.SMTP.Delimiter()); sub {
			r.Kind = "subaddress"
		} else {
			r.Kind = "catch_all"
		}
	}
	r.InternalOnly = routing.InternalOnly(cfg, addr)
	for _, l := range plan.Local {
		r.Deliver = append(r.Deliver, Destination{
			Mailbox: l.Mailbox.Email, Maildir: l.Mailbox.Dir, Tag: l.Tag, Filters: len(l.Filters),
		})
	}
	r.Forward = plan.Remote
	if a, ok := cfg.Account(addr); ok {
		r.Account = account(cfg, addr, a, now)
	}
	r.ReachedBy = reachedBy(cfg, addr)
	return r
}

func isMailbox(cfg *config.Config, addr string) bool {
	_, ok := storage.Resolve(cfg, addr)
	return ok
}

func account(cfg *config.Config, addr string, a *config.Account, now time.Time) *Account {
	_, domain, _ := storage.Split(addr)
	out := &Account{
		MainPassword: a.PasswordHash != "",
		Disabled:     a.Disabled,
		SendAs:       a.SendAs,
		PlusFolders:  a.PlusFolders,
		Quota:        size(cfg.UserQuota(addr)),
		DomainQuota:  size(cfg.DomainQuota(domain)),
	}
	for _, p := range a.AppPasswords {
		out.AppPasswords = append(out.AppPasswords, AppPassword{
			Name: p.Name, Protocols: p.Protocols, Expires: p.Expires, Expired: p.Expired(now),
		})
	}
	if v := a.Vacation; v != nil {
		out.Vacation = &Vacation{Active: v.Active(now), From: v.From, Until: v.Until, Subject: v.Subject, Days: v.Days}
	}
	ret := cfg.RetentionFor(addr)
	for f, age := range ret {
		out.Retention = append(out.Retention, fmt.Sprintf("%s %s", f, days(age)))
	}
	sort.Strings(out.Retention)

	// Outbound: mailbox, then domain, then global.
	d := findDomain(cfg, domain)
	var u *config.User
	for i := range cfg.Users {
		if cfg.Users[i].Email == addr {
			u = &cfg.Users[i]
		}
	}
	ob := &out.Outbound
	switch {
	case u != nil && u.Outbound != nil && u.Outbound.EgressIP != "":
		ob.EgressIP, ob.EgressFrom = u.Outbound.EgressIP, "mailbox"
	case d != nil && d.Outbound.EgressIP != "":
		ob.EgressIP, ob.EgressFrom = d.Outbound.EgressIP, "domain"
	}
	g := cfg.RateLimit.Outbound.User
	ob.MessagesPerHour, ob.RecipientsPerHour, ob.RateFrom = g.MessagesPerHour, g.RecipientsPerHour, "global"
	if !cfg.RateLimit.Outbound.IsEnabled() {
		ob.MessagesPerHour, ob.RecipientsPerHour, ob.RateFrom = 0, 0, "off"
	}
	if d != nil && (d.Outbound.Rate.MessagesPerHour > 0 || d.Outbound.Rate.RecipientsPerHour > 0) {
		ob.RateFrom = "global + domain " + rate(d.Outbound.Rate)
	}
	if u != nil && u.Outbound != nil && (u.Outbound.Rate.MessagesPerHour > 0 || u.Outbound.Rate.RecipientsPerHour > 0) {
		ob.RateFrom += " + mailbox " + rate(u.Outbound.Rate)
	}
	if u != nil {
		for i, f := range u.Filters {
			out.Filters = append(out.Filters, fmt.Sprintf("%d. %s", i+1, describe(f)))
		}
	}
	rw, ro := cfg.SharedMembers(addr)
	for _, m := range rw {
		out.SharedWith = append(out.SharedWith, m+" (read-write)")
	}
	for _, m := range ro {
		out.SharedWith = append(out.SharedWith, m+" (read-only)")
	}
	for _, s := range cfg.SharedWith(addr) {
		mode := "read-write"
		if s.ReadOnly {
			mode = "read-only"
		}
		out.CanOpen = append(out.CanOpen, fmt.Sprintf("%s as Shared.%s (%s)", s.Owner, s.Label, mode))
	}
	return out
}

// reachedBy finds the aliases, forwards and catch-alls that deliver to
// addr (as a mailbox or as a forward target).
func reachedBy(cfg *config.Config, addr string) []string {
	var out []string
	hits := func(p routing.Plan) bool {
		for _, l := range p.Local {
			if l.Mailbox.Email == addr {
				return true
			}
		}
		for _, r := range p.Remote {
			if strings.EqualFold(r, addr) {
				return true
			}
		}
		return false
	}
	for _, d := range cfg.Domains {
		keys := make([]string, 0, len(d.Aliases))
		for k := range d.Aliases {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			a := k + "@" + d.Name
			if a != addr && hits(routing.Resolve(cfg, cfg.Forwarding.SRSSecret, a)) {
				out = append(out, "alias "+a)
			}
		}
		if len(d.CatchAll) > 0 && hits(routing.Resolve(cfg, cfg.Forwarding.SRSSecret, probeLocal+"@"+d.Name)) {
			out = append(out, "catch-all of "+d.Name)
		}
	}
	for _, u := range cfg.Users {
		if u.Email != addr && len(u.ForwardTo) > 0 && hits(routing.Resolve(cfg, cfg.Forwarding.SRSSecret, u.Email)) {
			out = append(out, "forward from "+u.Email)
		}
	}
	return out
}

// FilterResult is what --test-filter reports for one mailbox.
type FilterResult struct {
	Mailbox string   `json:"mailbox"`
	Matched []string `json:"matched,omitempty"`
	Folder  string   `json:"folder"`
	Seen    bool     `json:"seen,omitempty"`
	Flagged bool     `json:"flagged,omitempty"`
	Discard bool     `json:"discard,omitempty"`
	Forward []string `json:"forward,omitempty"`
	// Vacation is "would reply", the reason it would not, or "".
	Vacation string `json:"vacation,omitempty"`
}

// TestFilter runs a message through the filters of every mailbox addr
// delivers into, without delivering it. from is the envelope sender
// assumed for the vacation check ("" skips it).
func TestFilter(cfg *config.Config, addr, from string, msg []byte, now time.Time) (Report, []FilterResult) {
	rep := Explain(cfg, addr, now)
	plan := routing.Resolve(cfg, cfg.Forwarding.SRSSecret, strings.ToLower(addr))
	var out []FilterResult
	for _, l := range plan.Local {
		o, idx := filter.Trace(l.Filters, msg)
		res := FilterResult{Mailbox: l.Mailbox.Email, Seen: o.Seen, Flagged: o.Flagged, Discard: o.Discard, Forward: o.Forward}
		for _, i := range idx {
			res.Matched = append(res.Matched, fmt.Sprintf("%d. %s", i+1, describe(l.Filters[i])))
		}
		res.Folder = o.Folder
		if res.Folder == "" && l.Tag != "" {
			if a, ok := cfg.Account(l.Mailbox.Email); ok && a.PlusFolders {
				res.Folder = l.Tag + " (if the folder exists, else INBOX)"
			}
		}
		if o.Junk {
			res.Folder = "Spam"
		}
		if res.Folder == "" {
			res.Folder = "INBOX"
		}
		if a, ok := cfg.Account(l.Mailbox.Email); ok && a.Vacation != nil && !o.Discard {
			switch {
			case !a.Vacation.Active(now):
				res.Vacation = "not active today"
			case from == "":
				res.Vacation = "pass --from to check the reply rules"
			default:
				addrs := append([]string{l.Mailbox.Email, strings.ToLower(addr)}, a.SendAs...)
				why := vacation.Check(vacation.Message{Mailbox: l.Mailbox.Email, Addresses: addrs,
					EnvelopeFrom: from, Spam: o.Junk, Raw: msg})
				if why == "" {
					res.Vacation = "would reply (once per " + fmt.Sprint(a.Vacation.Days) + " days per sender)"
				} else {
					res.Vacation = "no reply: " + why
				}
			}
		}
		out = append(out, res)
	}
	return rep, out
}

// describe renders a filter rule on one line.
func describe(f filter.Rule) string {
	var cond, act []string
	add := func(list *[]string, k, v string) {
		if v != "" {
			*list = append(*list, fmt.Sprintf("%s %q", k, v))
		}
	}
	add(&cond, "from", f.From)
	add(&cond, "to", f.To)
	add(&cond, "subject", f.Subject)
	add(&cond, "header", f.Header)
	if f.LargerThan > 0 {
		cond = append(cond, fmt.Sprintf("larger_than %d", f.LargerThan))
	}
	add(&act, "folder", f.Folder)
	add(&act, "forward_to", f.ForwardTo)
	for _, b := range []struct {
		on   bool
		name string
	}{{f.Junk, "junk"}, {f.Seen, "seen"}, {f.Flagged, "flagged"}, {f.Discard, "discard"}, {f.Stop, "stop"}} {
		if b.on {
			act = append(act, b.name)
		}
	}
	if len(cond) == 0 {
		cond = []string{"every message"}
	}
	return "if " + strings.Join(cond, " and ") + " -> " + strings.Join(act, ", ")
}

func findDomain(cfg *config.Config, name string) *config.Domain {
	for i := range cfg.Domains {
		if cfg.Domains[i].Name == name {
			return &cfg.Domains[i]
		}
	}
	return nil
}

func size(n int64) string {
	switch {
	case n == 0:
		return "unlimited"
	case n%(1<<30) == 0:
		return fmt.Sprintf("%dG", n>>30)
	case n%(1<<20) == 0:
		return fmt.Sprintf("%dM", n>>20)
	}
	return fmt.Sprintf("%d bytes", n)
}

func days(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	return d.String()
}

func rate(r config.OutboundRate) string {
	return fmt.Sprintf("(%d msg/h, %d rcpt/h)", r.MessagesPerHour, r.RecipientsPerHour)
}

// Print writes the report for a person.
func (r Report) Print(w io.Writer) {
	fmt.Fprintf(w, "%s\n", r.Address)
	kinds := map[string]string{
		"mailbox":    "a mailbox",
		"alias":      "an alias",
		"subaddress": "a subaddress of another address",
		"catch_all":  "not a mailbox nor an alias: the domain's catch-all takes it",
		"unknown":    "unknown: mail to it is refused (550 no such user)",
		"not_hosted": "not in a domain hosted here",
	}
	fmt.Fprintf(w, "  what it is     %s\n", kinds[r.Kind])
	if r.InternalOnly {
		fmt.Fprintf(w, "  internal only  accepts mail only from authenticated users of its domain\n")
	}
	for _, d := range r.Deliver {
		line := d.Mailbox + "  " + d.Maildir
		if d.Tag != "" {
			line += "  tag " + d.Tag
		}
		if d.Filters > 0 {
			line += fmt.Sprintf("  (%d filters)", d.Filters)
		}
		fmt.Fprintf(w, "  delivers to    %s\n", line)
	}
	for _, f := range r.Forward {
		fmt.Fprintf(w, "  forwards to    %s\n", f)
	}
	for _, b := range r.ReachedBy {
		fmt.Fprintf(w, "  reached by     %s\n", b)
	}
	a := r.Account
	if a == nil {
		return
	}
	fmt.Fprintf(w, "\n  account\n")
	state := "active"
	if a.Disabled {
		state = "DISABLED: no login, no sending, mail still arrives"
	}
	fmt.Fprintf(w, "    state        %s\n", state)
	pw := "set"
	if !a.MainPassword {
		pw = "none (the main password cannot log in)"
	}
	fmt.Fprintf(w, "    password     %s\n", pw)
	for _, p := range a.AppPasswords {
		line := p.Name
		if len(p.Protocols) > 0 {
			line += "  " + strings.Join(p.Protocols, ",")
		} else {
			line += "  all protocols"
		}
		if p.Expires != "" {
			line += "  until " + p.Expires
		}
		if p.Expired {
			line += "  EXPIRED"
		}
		fmt.Fprintf(w, "    app password %s\n", line)
	}
	if len(a.SendAs) > 0 {
		fmt.Fprintf(w, "    sends as     %s\n", strings.Join(a.SendAs, ", "))
	}
	fmt.Fprintf(w, "    quota        %s (domain %s)\n", a.Quota, a.DomainQuota)
	ob := a.Outbound
	if ob.EgressIP != "" {
		fmt.Fprintf(w, "    sends from   %s (set on the %s)\n", ob.EgressIP, ob.EgressFrom)
	}
	if ob.RateFrom == "off" {
		fmt.Fprintf(w, "    send limit   off\n")
	} else {
		fmt.Fprintf(w, "    send limit   %d msg/h, %d rcpt/h (%s)\n", ob.MessagesPerHour, ob.RecipientsPerHour, ob.RateFrom)
	}
	if v := a.Vacation; v != nil {
		state := "configured, not active today"
		if v.Active {
			state = "ACTIVE"
		}
		span := strings.TrimSpace(v.From + " .. " + v.Until)
		fmt.Fprintf(w, "    vacation     %s  %s  one reply per sender every %d days\n", state, span, v.Days)
	}
	for _, x := range a.Retention {
		fmt.Fprintf(w, "    retention    %s\n", x)
	}
	if a.PlusFolders {
		fmt.Fprintf(w, "    plus folders user+tag@ files into the folder \"tag\" when it exists\n")
	}
	for _, f := range a.Filters {
		fmt.Fprintf(w, "    filter       %s\n", f)
	}
	for _, s := range a.SharedWith {
		fmt.Fprintf(w, "    shared with  %s\n", s)
	}
	for _, s := range a.CanOpen {
		fmt.Fprintf(w, "    can open     %s\n", s)
	}
}

// PrintFilters writes the --test-filter results for a person.
func PrintFilters(w io.Writer, results []FilterResult) {
	if len(results) == 0 {
		fmt.Fprintln(w, "\n  no local mailbox: filters do not apply")
		return
	}
	for _, r := range results {
		fmt.Fprintf(w, "\n  %s\n", r.Mailbox)
		if len(r.Matched) == 0 {
			fmt.Fprintf(w, "    matched      no rule\n")
		}
		for _, m := range r.Matched {
			fmt.Fprintf(w, "    matched      %s\n", m)
		}
		if r.Discard {
			fmt.Fprintf(w, "    result       DISCARDED (accepted, never stored)\n")
		} else {
			flags := ""
			if r.Seen {
				flags += " seen"
			}
			if r.Flagged {
				flags += " flagged"
			}
			fmt.Fprintf(w, "    result       folder %s%s\n", r.Folder, flags)
		}
		for _, f := range r.Forward {
			fmt.Fprintf(w, "    copy to      %s\n", f)
		}
		if r.Vacation != "" {
			fmt.Fprintf(w, "    vacation     %s\n", r.Vacation)
		}
	}
}

// JSON writes v indented.
func JSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
