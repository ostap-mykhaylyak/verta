# DNS records

[← Documentation](README.md)

```dns
; MX — mail for the domain arrives here
example.com.                    IN MX    10 mail.example.com.
mail.example.com.               IN A     203.0.113.10

; SPF — who may send as this domain
example.com.                    IN TXT   "v=spf1 mx -all"

; DKIM — printed by: verta --generate-dkim example.com
default._domainkey.example.com. IN TXT   "v=DKIM1; k=rsa; p=MIIBIjANBg..."

; DMARC — what receivers should do when the above fail
_dmarc.example.com.             IN TXT   "v=DMARC1; p=quarantine; rua=mailto:postmaster@example.com"
```

The PTR record of the public IP must resolve to `server.hostname`, and
that name must resolve back to the same address. Large receivers check
this before accepting anything; `verta --security-check` verifies it.
