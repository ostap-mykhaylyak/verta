package config

import (
	"fmt"
	"strings"
)

// normalizeSendAs canonicalizes a send_as list for the account owner:
// lower case, a bare local part ("info") taken in the owner's domain,
// "@domain" kept as the whole-domain form. Every address must be in a
// domain this server hosts: sending as somebody else's domain is
// spoofing, and fails SPF and DMARC at the destination anyway.
func (c *Config) normalizeSendAs(owner string, list Targets) (Targets, error) {
	_, ownDomain, _ := strings.Cut(owner, "@")
	out := make(Targets, 0, len(list))
	for _, raw := range list {
		a := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case a == "":
			continue
		case !strings.Contains(a, "@"):
			a += "@" + ownDomain
		}
		local, domain, _ := strings.Cut(a, "@")
		if domain == "" || strings.Contains(domain, "@") {
			return nil, fmt.Errorf("send_as %q: invalid address", raw)
		}
		if !c.HasDomain(domain) {
			return nil, fmt.Errorf("send_as %q: domain %s is not hosted here", raw, domain)
		}
		if local == "" {
			a = "@" + domain // whole domain
		}
		out = append(out, a)
	}
	return out, nil
}

// validateSendAs normalizes every send_as list, for virtual users and
// for the bound account of system_user domains.
func (c *Config) validateSendAs() error {
	for i := range c.Users {
		u := &c.Users[i]
		list, err := c.normalizeSendAs(u.Email, u.SendAs)
		if err != nil {
			return fmt.Errorf("user %s: %w", u.Email, err)
		}
		u.SendAs = list
	}
	for i := range c.Domains {
		d := &c.Domains[i]
		if len(d.Storage.SendAs) == 0 {
			continue
		}
		if d.Storage.Type != StorageSystemUser {
			return fmt.Errorf("domain %s: storage.send_as only applies to system_user; set send_as on the user", d.Name)
		}
		list, err := c.normalizeSendAs(d.Storage.User+"@"+d.Name, d.Storage.SendAs)
		if err != nil {
			return fmt.Errorf("domain %s: storage.%w", d.Name, err)
		}
		d.Storage.SendAs = list
	}
	return nil
}

// MaySendAs reports whether the authenticated user may use addr as a
// sender, in MAIL FROM or in the From header: its own address, or one
// granted by send_as (an exact address, or "@domain" for any address
// of that domain).
func (c *Config) MaySendAs(user, addr string) bool {
	user, addr = strings.ToLower(user), strings.ToLower(addr)
	if addr == user {
		return true
	}
	_, domain, ok := strings.Cut(addr, "@")
	if !ok {
		return false
	}
	match := func(list Targets) bool {
		for _, a := range list {
			if a == addr || a == "@"+domain {
				return true
			}
		}
		return false
	}
	for _, u := range c.Users {
		if u.Email == user {
			return match(u.SendAs)
		}
	}
	for _, d := range c.Domains {
		if d.Storage.Type == StorageSystemUser && user == d.Storage.User+"@"+d.Name {
			return match(d.Storage.SendAs)
		}
	}
	return false
}
