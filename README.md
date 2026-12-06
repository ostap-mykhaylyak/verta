# verta

[![CI](https://github.com/ostap-mykhaylyak/verta/actions/workflows/ci.yml/badge.svg)](https://github.com/ostap-mykhaylyak/verta/actions/workflows/ci.yml)

Enterprise mail server in Go. A single static binary that replaces
Postfix, Dovecot and Rspamd: SMTP, IMAP and POP3, sender
authentication, spam and virus filtering, outbound reputation
management, and an administrative API.

Built for hosting providers, multi-domain mail hosting, dedicated
servers, VPS and LXD/LXC containers.

---

## Design principles

**Secure by default.** Verta cannot be configured into an open relay:
on port 25 a recipient is either a local mailbox or the transaction is
refused, and no code path exists that would relay it. Authentication
is offered only over TLS. Anything not explicitly enabled stays off,
and an insecure configuration — the admin API without keys, spam
thresholds in the wrong order, a container without a public address —
is a startup error, not a warning.

**Operable.** Every subsystem writes structured JSON events. Three
diagnostic commands verify the deployment against reality, including a
real open-relay attempt against the running server. A broken domain
file takes down that domain, not the server.

**Single binary.** Static, no runtime dependencies, `amd64` and
`arm64`.

---

## Quick start

```sh
curl -LO https://github.com/ostap-mykhaylyak/verta/releases/download/v0.10.0/verta-v0.10.0-linux-amd64.tar.gz
tar xzf verta-*.tar.gz && cd verta-*
sudo ./verta --init
sudo systemctl daemon-reload
sudo systemctl enable --now verta
```

`--init` installs the binary, creates `/etc/verta` with a commented
configuration and an example domain, and installs the systemd unit. It
never overwrites an existing configuration, so running it again from a
newer bundle is the upgrade. See
[Installation and upgrade](docs/installation.md).

The server lives in `/etc/verta/config.yaml`, every hosted domain in a
file of its own:

```yaml
# /etc/verta/domains/example.com.yaml
name: example.com
dkim_selector: default

users:
  - email: mario@example.com
    maildir: /var/mail/example.com/mario
    password_hash: "$argon2id$..."    # verta --hash-password
aliases:
  info: mario
```

```sh
verta --generate-dkim example.com   # prints the DNS record to publish
verta --check-config
verta reload
verta --audit && verta --security-check
```

The last two say what is still missing: a certificate, a DNS record, a
permission that is too open.

---

## Documentation

One guide per part of the configuration, in [docs/](docs/README.md).

| | |
|---|---|
| **Getting started** | [Installation and upgrade](docs/installation.md) · [Configuration layout](docs/configuration.md) · [DNS records](docs/dns.md) · [TLS certificates](docs/tls.md) |
| **Domains and accounts** | [Domains and mailboxes](docs/domains-and-mailboxes.md) · [Aliases, forwarding and filters](docs/aliases-forwarding-filters.md) · [Disk quotas](docs/quotas.md) · [Account settings](docs/accounts.md) |
| **Protocols** | [SMTP and submission](docs/smtp.md) · [IMAP and POP3](docs/imap-pop3.md) |
| **Filtering** | [SPF, DKIM and DMARC](docs/spf-dkim-dmarc.md) · [Spam filtering](docs/antispam.md) · [Antivirus](docs/antivirus.md) · [Blacklists](docs/blacklists.md) · [Rate limiting](docs/rate-limiting.md) |
| **Outbound delivery** | [Outbound queue](docs/outbound-queue.md) · [Outbound IP rotation](docs/outbound-ip.md) · [Per-domain and per-mailbox policy](docs/outbound-policy.md) · [Reputation and warm-up](docs/reputation.md) |
| **Operations** | [Administrative API](docs/api.md) · [Running in a container](docs/container.md) · [Port 25 only from the mail container](docs/container-smtp-egress.md) · [Logging](docs/logging.md) · [Status and diagnostics](docs/diagnostics.md) · [Command reference](docs/commands.md) |

---

## Commands

The service verbs are bare words; everything else is a `--flag`.

```
verta start | stop | reload | restart

verta --init | --purge                  install, upgrade, remove
verta --check-config                    validate config and domain files
verta --status [--json]                 what the running daemon is doing
verta --audit                           local configuration and permissions
verta --security-check [--host a]       probe the live deployment
verta --container-check                 public identity of a container
verta --explain <address>               what verta does with an address
verta --test-filter <address> < msg     run a message through the filters
verta --report [--since 24h]            summarize the logs
verta --hash-password                   argon2id hash of a password
verta --generate-password               strong password and its hash
verta --generate-dkim <domain>          DKIM key and its DNS record
```

Every option is in the [command reference](docs/commands.md).

---

## Building

Go 1.26 or newer.

```sh
make            # bin/verta          (linux/amd64, static)
make release    # + bin/verta-arm64  (linux/arm64, static)
make test       # go test ./... -race
make install    # install binary, config skeleton and unit
```

Releases are built by CI from a tag, after the full suite passes, and
published with the systemd unit, a sample configuration, this
documentation and `SHA256SUMS`.

---

## Project status

Feature-complete against the original specification: SMTP with
structural anti-relay, authenticated submission, IMAP and POP3,
SPF/DKIM/DMARC, spam and virus filtering, blacklists, rate limiting,
reputation with warm-up, the administrative API, container identity
and the diagnostic commands. Recipient routing adds aliases,
distribution lists, catch-all, forwarding with SRS, and per-mailbox
delivery filters. Accounts have app passwords, suspension, out-of-office
replies, subaddresses, folder retention, internal-only lists and shared
mailboxes, and can be changed through the API.

Deliberately not implemented yet: Prometheus metrics, ARC (RFC 8617),
OAuth2, and Linux user authentication via PAM.

## License

See [LICENSE](LICENSE).
