# Outbound SMTP only from the mail container

[← Documentation](README.md)

When verta runs in a container next to other containers (websites,
shops, panels), any of them can open connections to port 25 on the
internet. A compromised WordPress, a forgotten plugin or a cron job
pointed at an old host then sends mail **around** verta: none of it
shows in verta's logs, none of it obeys its rate limits and pacing, and
the hosting provider sees "unusual SMTP traffic" from the server's
public IP. Finding the culprit takes a packet capture on the host,
container by container.

The fix is a host firewall rule: only the mail container may reach port
25 outside the host; every other attempt is refused and logged with the
container's internal address. Websites send through verta on the
submission port (587, authenticated), where every message is logged,
rate-limited and signed.

This page is for an LXD or Incus host with the default bridge. Adapt
the names and addresses.

| Placeholder | Meaning | Example |
|---|---|---|
| `lxdbr0` | the containers' bridge (`incusbr0` on Incus) | `lxdbr0` |
| `10.1.0.20` | the mail container's IPv4 on the bridge | `10.1.0.20` |
| `fd42::20` | its IPv6 on the bridge, if it has one | `fd42::20` |
| `mail` | the mail container's name | `mail` |

## Why a separate nftables table

LXD and Incus manage their own nftables tables. The rule lives in a
table of its own, `inet smtp_guard`:

- in nftables a `reject` or `drop` in any base chain is final, whatever
  the other tables say, so the guard cannot be bypassed by LXD's
  `accept` rules;
- reloading the guard never touches LXD's tables. Do **not** enable the
  distribution's `nftables.service` for this: its default
  `/etc/nftables.conf` starts with `flush ruleset`, which wipes LXD's
  rules on every reload.

## 0. Prerequisites

```bash
command -v nft || apt install -y nftables
```

The rule recognizes the mail container by address, so pin it:

```bash
lxc config device get mail eth0 ipv4.address
```

If that prints nothing:

```bash
lxc config device override mail eth0 ipv4.address=10.1.0.20
```

## 1. The rules

```bash
cat > /etc/smtp-guard.nft <<'EOF'
# Declare-then-delete makes the file reloadable without duplicates.
table inet smtp_guard
delete table inet smtp_guard

# Outbound SMTP (25/tcp) from containers: only the mail server may
# reach the internet on port 25; everything else is logged and refused.
table inet smtp_guard {
    set mail_v4 { type ipv4_addr; elements = { 10.1.0.20 } }
    set mail_v6 { type ipv6_addr; elements = { fd42::20 } }

    chain forward {
        type filter hook forward priority -10; policy accept;

        iifname "lxdbr0" tcp dport 25 ip saddr @mail_v4 accept
        iifname "lxdbr0" tcp dport 25 ip6 saddr @mail_v6 accept

        iifname "lxdbr0" oifname != "lxdbr0" tcp dport 25 limit rate 10/minute log prefix "smtp-egress-block: " level warn
        iifname "lxdbr0" oifname != "lxdbr0" tcp dport 25 reject with tcp reset
    }
}
EOF
nft -f /etc/smtp-guard.nft && nft list table inet smtp_guard
```

- `reject with tcp reset` makes the attempt fail at once instead of
  hanging until the client's timeout.
- `limit rate 10/minute` keeps a runaway container from flooding the
  kernel log; the reject still applies to every attempt.
- `oifname != "lxdbr0"` only concerns traffic leaving the host:
  containers keep talking to each other on port 25.
- No IPv6 on the bridge: drop the `mail_v6` set and its rule.

## 2. Check

Any other container must be refused:

```bash
lxc exec web -- timeout 5 bash -c 'echo > /dev/tcp/gmail-smtp-in.l.google.com/25' && echo OPEN || echo BLOCKED
```

The mail container must get through:

```bash
lxc exec mail -- timeout 5 bash -c 'echo > /dev/tcp/gmail-smtp-in.l.google.com/25' && echo OPEN || echo BLOCKED
```

The refused attempt is in the kernel log:

```bash
journalctl -k -g smtp-egress-block --since "10 min ago"
```

Refused attempts per container today:

```bash
journalctl -k -g smtp-egress-block --since today -o cat | grep -o 'SRC=[^ ]*' | sort | uniq -c | sort -rn
```

Match the addresses to containers with `lxc list -c n4`.

## 3. Load at boot

```bash
cat > /etc/systemd/system/smtp-guard.service <<'EOF'
[Unit]
Description=Allow outbound SMTP only from the mail server container
After=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/smtp-guard.nft
ExecStop=/usr/sbin/nft delete table inet smtp_guard

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload && systemctl enable --now smtp-guard
```

After editing `/etc/smtp-guard.nft`: `systemctl restart smtp-guard`.

## 4. Websites send through verta

Point each site's SMTP plugin at the mail container on the submission
port, authenticated with a mailbox of the site's domain:

| Setting | Value |
|---|---|
| Host | `10.1.0.20` (or the public mail hostname) |
| Port | `587`, STARTTLS |
| User / password | a mailbox of the site's domain |

The sender, both `MAIL FROM` and the `From` header, must be the
authenticated mailbox itself, or an address granted to it with
`send_as` (see [Authentication and submission](smtp.md#authentication-and-submission)). A site
that sends as `noreply@` therefore needs either its own `noreply@`
mailbox or `send_as: [noreply]` on the mailbox it logs in with; verta
refuses anything else with `sender_mismatch`.

Before enabling the guard on a busy host, run the check in step 2 for a
day with only the `log` rule (comment out the `reject` line): the
refused-attempts count shows which containers still send directly.

## Removing it

```bash
systemctl disable --now smtp-guard
rm /etc/systemd/system/smtp-guard.service /etc/smtp-guard.nft
systemctl daemon-reload
```
