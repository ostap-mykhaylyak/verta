# Spam filtering

[← Documentation](README.md)

```yaml
antispam:
  enabled: true
  bayes_file: /var/lib/verta/bayes
  tag_score: 5              # stamp X-Spam-Status: Yes
  quarantine_score: 10      # deliver into .Spam
  reject_score: 20          # refuse at DATA with 550
  reject_executables: true
```

The thresholds must escalate (`tag ≤ quarantine ≤ reject`); any other
order is refused at load time, because it would silently invert the
operator's intent.

A **Bayesian classifier** trained on your own corpus, combined with
heuristics over headers, links and attachments: missing `Message-ID`
or `Date`, display-name spoofing (`"servizio@banca.it" <thief@evil>`),
all-caps subjects, raw-IP links, spaced-out text.

The classifier stays silent until it has seen at least 20 ham and 20
spam messages — an untrained filter guessing from a handful of
examples is worse than no filter at all. Probabilities are combined in
log space, so a long message cannot underflow to a nonsensical score,
and ham evidence is weighted double, because a false positive costs
the user far more than a false negative.

**Authenticated mail is credited.** A message that passes DMARC (or is
at least DKIM- or SPF-authenticated) comes from an accountable domain —
if it turns out to be spam, you block the domain — so its score is
discounted (`DMARC_PASS`, shown in `X-Spam-Status`). Ordinary heuristic
noise, like a forwarded newsletter with many links, one on a URI
blacklist, no longer bounces legitimate authenticated mail. A blatantly
spammy message that happens to be authenticated still scores over the
threshold and is caught.

Executable attachments (`.exe`, `.scr`, `.js`, `.vbs`, …) are refused
outright whatever the score, and a double extension —
`fattura.pdf.exe`, which a client hiding known extensions shows as
`fattura.pdf` — is flagged as the disguise it is.
