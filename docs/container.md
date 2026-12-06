# Running in a container

[← Documentation](README.md)

```yaml
container:
  enabled: true
  type: lxd
  public_ip: "203.0.113.10"
  internal_ip: "10.1.0.20"
```

From the outside, a containerized verta is indistinguishable from one
installed on the metal. The SMTP banner, the EHLO name, the trace
headers and even the Maildir file names carry `server.hostname` and
`public_ip` — never the container's own name, never an address from
the internal bridge:

```
220 mail.example.com ESMTP Verta          correct
220 container01.lxd ESMTP Verta           never
```

A source address on the internal network — a webmail submitting
through verta is the common case — is recorded in outgoing trace
headers as the public IP, so relayed mail never carries your private
topology. Public sender addresses are preserved: the real origin of
inbound mail stays traceable.

Storage works with an internal Maildir, an LXD bind mount or a ZFS
dataset; point the mailbox paths wherever the volume is mounted.

IMAP UIDs are assigned under a per-folder file lock
(`verta-uidlist.lock`, flock on Linux), so concurrent sessions on one
mailbox, or another process sharing the storage, never hand out the
same UID twice. That makes one folder safe to share; it does not make
two verta instances interchangeable (queue and limits are per
instance).

Verify the whole thing with `verta --container-check`.

**Close port 25 to the other containers.** On a host shared with
websites, let only the mail container reach port 25 outside the host,
so nothing can send mail around verta. See
[docs/container-smtp-egress.md](container-smtp-egress.md).

**Backups are not verta's job.** Snapshot the mail storage, the queue
and the DKIM keys with LXD or ZFS snapshots, and keep a copy of
`/etc/verta`.
