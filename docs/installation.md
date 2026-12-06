# Installation and upgrade

[← Documentation](README.md)

Download the bundle for your architecture, unpack it and let the
binary provision the system:

```sh
curl -LO https://github.com/ostap-mykhaylyak/verta/releases/download/v0.10.0/verta-v0.10.0-linux-amd64.tar.gz
tar xzf verta-*.tar.gz && cd verta-*
sudo ./verta --init
sudo systemctl daemon-reload
sudo systemctl enable --now verta
verta --status
```

`--init` installs the binary to `/usr/sbin/verta`, creates
`/etc/verta` with its `domains/` directory, `/var/log/verta` and
`/var/lib/verta` with the queue and DKIM directories, writes a
commented configuration and an example domain file, and installs the
systemd unit. It never overwrites an existing configuration, so
**running it again from a newer bundle is the upgrade path**:

```sh
tar xzf verta-v0.10.0-linux-amd64.tar.gz && cd verta-v0.10.0-linux-amd64
sudo ./verta --init            # replaces the binary, keeps your config
sudo systemctl restart verta
```

Verify the download first if you like:

```sh
curl -LO https://github.com/ostap-mykhaylyak/verta/releases/latest/download/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

Before the server is useful you need a hostname, a domain and a
certificate — `init` prints the steps, and:

```sh
verta --check-config
verta --audit && verta --security-check
```

will tell you what is still missing.

To remove everything verta owns — configuration, domains, logs,
queue, DKIM keys, learned spam corpus and the unit:

```sh
verta --purge          # lists what it will delete and asks first
verta --purge --yes    # unattended
```

Purge destroys the DKIM private keys and every queued message, so it
requires the confirmation to be typed in full. It stops the service,
removes the configuration, logs and state, and finally the binary
itself. Mailboxes outside those paths are not touched.

Building from source is described in [Building](../README.md#building).
