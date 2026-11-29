# dmarc_check

A stdlib-only Python 3 CLI tool that audits a domain's email authentication (SPF, DKIM, DMARC, MX) and prints a ranked plain-English report. Designed for IT freelancers helping small businesses whose email lands in spam.

## What It Checks

| Check | What It Validates | Severity Levels |
|-------|-------------------|-----------------|
| **SPF** | Exactly one `v=spf1` record; no `+all`; has explicit `all` mechanism; DNS lookup count ≤ 10; no include/redirect loops | high / medium / info |
| **DMARC** | Record exists at `_dmarc.domain`; policy `p=quarantine` or `p=reject` (not `p=none`); has `rua` reporting address; only one record | high / medium / low |
| **DKIM** | At least one selector publishes a key with non-empty `p=`; checks common selectors (google, selector1, selector2, k1, default, s1, s2) plus custom | high / medium / info |
| **MX** | At least one MX record exists | high / info |

## Usage

```bash
# Check a single domain
python3 dmarc_check.py example.com

# Check with custom DKIM selectors
python3 dmarc_check.py example.com --selectors google,selector1,custom

# Output as JSON
python3 dmarc_check.py example.com --json

# Run built-in demo (no network)
python3 dmarc_check.py --demo
```

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | No high-severity findings |
| 1 | At least one high-severity finding |
| 2 | Usage error (missing domain) |

## Sample Output

### Demo Mode (`python3 dmarc_check.py --demo`)

```

Email Auth Report for example-dental.test
==================================================

[HIGH] SPF: SPF uses '+all' (allows any sender)
    Fix: Change '+all' to '~all' (softfail) or '-all' (hardfail)
    Raw: v=spf1 +all

[HIGH] MX: MX records missing - domain cannot receive email
    Fix: Add MX records pointing to your mail server(s)

[MEDIUM] DMARC: DMARC policy is 'p=none' (monitoring only)
    Fix: Change to 'p=quarantine' or 'p=reject' to enforce protection
    Raw: v=DMARC1; p=none

[MEDIUM] DKIM: DKIM key for selector 'selector1' is revoked (empty p=)
    Fix: Generate a new DKIM key pair and update the DNS record
    Raw: v=DKIM1; k=rsa; p=

[LOW] DMARC: DMARC missing 'rua' (aggregate reporting address)
    Fix: Add 'rua=mailto:dmarc@yourdomain.com' to receive reports
    Raw: v=DMARC1; p=none

[INFO] SPF: SPF record: v=spf1 +all
    Fix: Verify this lists all authorized senders
    Raw: v=spf1 +all

[INFO] DMARC: DMARC record: v=DMARC1; p=none
    Fix: Verify policy and reporting addresses
    Raw: v=DMARC1; p=none
```

### Live Check (`python3 dmarc_check.py google.com`)

```

Email Auth Report for google.com
==================================================

[MEDIUM] DKIM: No DKIM found on common selectors; check your provider's selector
    Fix: Ask your email provider for the correct DKIM selector and publish the key

[INFO] SPF: SPF record: v=spf1 include:_spf.google.com ~all
    Fix: Verify this lists all authorized senders
    Raw: v=spf1 include:_spf.google.com ~all

[INFO] SPF: SPF uses '~all' (softfail - OK)
    Fix: Consider '-all' (hardfail) if all senders are known
    Raw: v=spf1 include:_spf.google.com ~all

[INFO] DMARC: DMARC record: v=DMARC1; p=reject; rua=mailto:mailauth-reports@google.com
    Fix: Verify policy and reporting addresses
    Raw: v=DMARC1; p=reject; rua=mailto:mailauth-reports@google.com

[INFO] MX: MX records found: 10 smtp.google.com.
    Fix: Verify these point to your current mail provider
    Raw: 10 smtp.google.com.
```

## JSON Output Example

```bash
$ python3 dmarc_check.py --demo --json
[
  {
    "severity": "high",
    "check": "SPF",
    "message": "SPF uses '+all' (allows any sender)",
    "fix": "Change '+all' to '~all' (softfail) or '-all' (hardfail)",
    "raw": "v=spf1 +all"
  },
  {
    "severity": "high",
    "check": "MX",
    "message": "MX records missing - domain cannot receive email",
    "fix": "Add MX records pointing to your mail server(s)",
    "raw": ""
  },
  {
    "severity": "medium",
    "check": "DMARC",
    "message": "DMARC policy is 'p=none' (monitoring only)",
    "fix": "Change to 'p=quarantine' or 'p=reject' to enforce protection",
    "raw": "v=DMARC1; p=none"
  },
  {
    "severity": "medium",
    "check": "DKIM",
    "message": "DKIM key for selector 'selector1' is revoked (empty p=)",
    "fix": "Generate a new DKIM key pair and update the DNS record",
    "raw": "v=DKIM1; k=rsa; p="
  },
  {
    "severity": "low",
    "check": "DMARC",
    "message": "DMARC missing 'rua' (aggregate reporting address)",
    "fix": "Add 'rua=mailto:dmarc@yourdomain.com' to receive reports",
    "raw": "v=DMARC1; p=none"
  },
  {
    "severity": "info",
    "check": "SPF",
    "message": "SPF record: v=spf1 +all",
    "fix": "Verify this lists all authorized senders",
    "raw": "v=spf1 +all"
  },
  {
    "severity": "info",
    "check": "DMARC",
    "message": "DMARC record: v=DMARC1; p=none",
    "fix": "Verify policy and reporting addresses",
    "raw": "v=DMARC1; p=none"
  }
]
```

## Implementation Notes

- **DNS lookups**: Uses DNS-over-HTTPS via Cloudflare (`https://cloudflare-dns.com/dns-query`) with `Accept: application/dns-json`
- **Resolver injection**: The `resolve(name, rtype) -> list[str]` function is injectable for testing; no network calls in tests
- **Long TXT records**: a record split into several quoted strings is joined back into one; separate TXT records (SPF next to a site-verification token) stay separate
- **Failed lookups**: a network error or DNS server failure is reported as an error (exit 2), never as a missing record
- **SPF lookup counting**: Recursively follows `include:` and `redirect=` with loop detection; counts `a`, `mx`, `ptr`, `exists:` as 1 each
- **No dependencies**: Python 3 standard library only (`urllib`, `json`, `re`, `argparse`)
- **Single module**: no packaging, config files or logging framework

## Running Tests

```bash
python3 -m unittest -v test_dmarc_check
```

Expected output: `Ran 25 tests in ... OK`