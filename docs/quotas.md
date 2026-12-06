# Disk quotas

[← Documentation](README.md)

A disk limit can be set on a **whole domain** — all its mailboxes share
the space — and on a **single mailbox**. Both are enforced together: a
message is accepted only if it fits the mailbox's own quota *and* the
domain's shared allowance.

```yaml
# /etc/verta/domains/example.com.yaml
name: example.com
quota: 10G                       # all mailboxes together share 10 GB

users:
  - email: admin@example.com
    maildir: /var/mail/example.com/admin
    quota: 2G                    # this mailbox: at most 2 GB
  - email: info@example.com
    maildir: /var/mail/example.com/info
    # no quota: limited only by the domain's shared 10 GB
```

Sizes are binary (`1G` = 1024 MB); `500M`, `2000M`, `10G`, or a plain
byte count all work. An empty or absent quota is unlimited.

When a message would overflow either limit it is **deferred with
`452 4.2.2 over quota`, never dropped**: the sending server keeps
retrying and only bounces on its own timeout, so mail is never silently
lost while a mailbox is full. Usage is measured from the Maildir on disk
(all folders) and cached briefly, so an expunge frees space within about
a minute.

Quotas are read live from the domain files, so `verta reload` applies a
new limit without a restart.

Clients see the quota too: verta implements the **IMAP QUOTA extension
(RFC 2087)**, so Thunderbird and others show a usage bar and how much
space is left. The reported limit is the mailbox's own quota, or the
domain's shared one when the mailbox has none; setting a quota from a
client is refused (quotas are managed in the configuration).
