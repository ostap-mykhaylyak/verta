# verta documentation

One guide per part of the configuration. Every key shown here is also
in the commented `config.yaml` and example domain file that
`verta --init` writes.

## Getting started

| Guide | What it covers |
|---|---|
| [Installation and upgrade](installation.md) | `--init`, upgrading from a newer bundle, verifying the download, `--purge` |
| [Configuration layout](configuration.md) | `config.yaml`, the `domains/` directory, reloads |
| [DNS records](dns.md) | MX, SPF, DKIM, DMARC and reverse DNS |
| [TLS certificates](tls.md) | wildcard certificates on the hosted domain, SNI, renewal |

## Domains and accounts

| Guide | What it covers |
|---|---|
| [Domains and mailboxes](domains-and-mailboxes.md) | virtual and system-user mailboxes, password hashes |
| [Aliases, forwarding and filters](aliases-forwarding-filters.md) | aliases, lists, catch-all, forwarding with SRS, delivery filters |
| [Disk quotas](quotas.md) | per-mailbox and per-domain limits |
| [Account settings](accounts.md) | app passwords, suspension, out-of-office, subaddresses, retention, internal-only lists, shared mailboxes |

## Protocols

| Guide | What it covers |
|---|---|
| [SMTP and submission](smtp.md) | listeners, limits, authenticated submission, `send_as` |
| [IMAP and POP3](imap-pop3.md) | mail access, folders, the `Shared` namespace |

## Filtering and sender authentication

| Guide | What it covers |
|---|---|
| [SPF, DKIM and DMARC](spf-dkim-dmarc.md) | inbound checks and outbound signing |
| [Spam filtering](antispam.md) | scoring, thresholds, quarantine, learning |
| [Antivirus](antivirus.md) | ClamAV scanning |
| [Blacklists](blacklists.md) | DNSBL on the connecting IP, URIBL on links in the body |
| [Rate limiting](rate-limiting.md) | inbound and outbound limits, custom rules |

## Outbound delivery

| Guide | What it covers |
|---|---|
| [Outbound queue](outbound-queue.md) | retries, bounces, pacing per destination |
| [Outbound IP rotation](outbound-ip.md) | several source addresses, binding inside LXD |
| [Per-domain and per-mailbox outbound policy](outbound-policy.md) | source IP, limits and pacing per customer |
| [Reputation and warm-up](reputation.md) | sender scores, warm-up of new IPs |

## Operations

| Guide | What it covers |
|---|---|
| [Administrative API](api.md) | read endpoints, account changes, keys |
| [Running in a container](container.md) | public identity in LXD/LXC, shared storage, backups |
| [Outbound SMTP only from the mail container](container-smtp-egress.md) | closing port 25 to the other containers on the host |
| [Logging](logging.md) | events, following one message, alerts, audit, remote copy, daily report, rotation |
| [Status and diagnostics](diagnostics.md) | `--status`, `--audit`, `--security-check`, `--explain`, `--test-filter` |
| [Command reference](commands.md) | every command and flag |
