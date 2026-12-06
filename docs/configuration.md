# Configuration layout

[← Documentation](README.md)

```
/etc/verta/
├── config.yaml                    the server: listeners, TLS, policy
└── domains/
    ├── example.com.yaml           one file per hosted domain
    └── studenti.ente.it.yaml
```

Domains live outside the main configuration deliberately. Adding a
customer, changing one mailbox password or handing a domain to a
provisioning script must not mean rewriting the file that also holds
the listeners and the TLS settings — and a syntax error in one
customer's file must not take the whole server down. A domain file
that fails to parse is logged and skipped; every other domain keeps
working.

Apply any change with `verta reload` (or `systemctl reload verta`).
A configuration that fails to load is never applied: the previous one
stays active and the error is logged.

The directory can be moved:

```yaml
# /etc/verta/config.yaml
domains_dir: /etc/verta/domains
```

When unset it resolves next to the configuration file, which keeps a
staging copy self-contained.
