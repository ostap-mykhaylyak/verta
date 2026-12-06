# TLS certificates

[← Documentation](README.md)

Certificates are **wildcards issued on the configured domain**, in the
standard Let's Encrypt layout. There is never a per-subdomain
directory:

```
mail.example.com        →  /etc/letsencrypt/live/example.com/
mail.studenti.ente.it   →  /etc/letsencrypt/live/studenti.ente.it/
```

```yaml
tls:
  cert_root: /etc/letsencrypt/live
  min_version: "1.2"        # or "1.3"; SSLv3/1.0/1.1 are never offered
  expiry_warn_days: 14
```

The "base domain" is exactly the domain declared in `domains/` — no
heuristics that would get `studenti.ente.it` wrong. SNI resolves the
client-sent name to the longest configured domain suffix, so with both
`ente.it` and `studenti.ente.it` hosted, the more specific one wins.

Renewed certificates are picked up on `verta reload` and
automatically every 12 hours. A missing certificate is a warning, not
a crash: the domains whose certificates load keep working. The
protocols that carry credentials — submission, IMAP, POP3 and the API
— refuse to start without one.

If verta starts before the certificate is in place — a common order
on a first install — those listeners are skipped, and **`verta reload`
brings them up as soon as the certificate is present**, no restart
needed. `verta --status` reports the listeners actually bound, so you
can see exactly which ones came up.
