#!/usr/bin/env python3
"""dmarc_check - Email authentication auditor for SPF, DKIM, DMARC, MX.

Usage:
  python3 dmarc_check.py example.com [more.com ...] [--selectors google,selector1] [--json] [--demo]

Exit codes:
  0 - no high findings
  1 - high finding(s) present
  2 - usage error
"""

import argparse
import sys
import json
import urllib.request
import urllib.error
import re
from typing import Callable, List, Dict, Any, Set, Tuple, Optional

# ─── Constants ──────────────────────────────────────────────────────────────
DEFAULT_SELECTORS = ["google", "selector1", "selector2", "k1", "default", "s1", "s2"]
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
DOH_URL = "https://cloudflare-dns.com/dns-query"

# ─── Demo data for --demo flag ──────────────────────────────────────────────
DEMO_RECORDS = {
    # example-dental.test - deliberately misconfigured
    ("example-dental.test", "TXT"): ["v=spf1 +all"],
    ("_dmarc.example-dental.test", "TXT"): ["v=DMARC1; p=none"],
    ("selector1._domainkey.example-dental.test", "TXT"): ["v=DKIM1; k=rsa; p="],
    ("example-dental.test", "MX"): [],
}

# ─── Helpers ────────────────────────────────────────────────────────────────
def _strip_quotes(s: str) -> str:
    """Remove surrounding quotes from TXT record data."""
    s = s.strip()
    if s.startswith('"') and s.endswith('"'):
        s = s[1:-1]
    return s


class DNSLookupError(Exception):
    """A DNS query failed (network error or server failure), as opposed to 'no such record'."""


def _txt_from_answer(data: str) -> str:
    """One DoH TXT answer may hold several quoted chunks ("a" "b"); join them into one record."""
    chunks = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
    return "".join(chunks) if chunks else data.strip()


# ─── Resolver ───────────────────────────────────────────────────────────────
def resolve_doh(name: str, rtype: str) -> List[str]:
    """DNS-over-HTTPS lookup via Cloudflare's JSON API. Returns one string per record.

    'No such record' (NOERROR with no answer, or NXDOMAIN) returns []. A failed lookup raises
    DNSLookupError so it is never reported as a missing record.
    """
    url = f"{DOH_URL}?name={name}&type={rtype}"
    req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError, OSError) as exc:
        raise DNSLookupError(f"{rtype} lookup for {name} failed: {exc}") from exc
    status = data.get("Status", 0)
    if status not in (0, 3):  # 0 = NOERROR, 3 = NXDOMAIN; anything else is a server failure
        raise DNSLookupError(f"{rtype} lookup for {name} failed: DNS status {status}")
    wanted = {"TXT": 16, "MX": 15}[rtype]
    records = []
    for ans in data.get("Answer", []):
        if ans.get("type") != wanted:  # skip CNAMEs in the chain
            continue
        records.append(_txt_from_answer(ans.get("data", "")) if wanted == 16 else ans.get("data", ""))
    return records


def demo_resolver(name: str, rtype: str) -> List[str]:
    """Fake resolver for --demo mode using built-in records."""
    return DEMO_RECORDS.get((name, rtype), [])


# ─── SPF Checking ───────────────────────────────────────────────────────────
def check_spf(domain: str, resolver: Callable[[str, str], List[str]]) -> List[Dict[str, Any]]:
    """Check SPF records for a domain. Returns list of findings."""
    findings = []
    txt_records = resolver(domain, "TXT")

    spf_records = [r for r in txt_records if r.startswith("v=spf1")]

    if not spf_records:
        findings.append({
            "severity": "high",
            "check": "SPF",
            "message": "SPF record missing",
            "fix": "Add a TXT record starting with 'v=spf1' listing authorized senders",
            "raw": ""
        })
        return findings

    if len(spf_records) > 1:
        findings.append({
            "severity": "high",
            "check": "SPF",
            "message": f"Multiple SPF records found ({len(spf_records)})",
            "fix": "Consolidate into a single SPF record",
            "raw": " | ".join(spf_records)
        })
        return findings

    spf = spf_records[0]
    findings.append({
        "severity": "info",
        "check": "SPF",
        "message": f"SPF record: {spf}",
        "fix": "Verify this lists all authorized senders",
        "raw": spf
    })

    # Check mechanisms
    if "+all" in spf:
        findings.append({
            "severity": "high",
            "check": "SPF",
            "message": "SPF uses '+all' (allows any sender)",
            "fix": "Change '+all' to '~all' (softfail) or '-all' (hardfail)",
            "raw": spf
        })

    has_all = any(mech in spf for mech in ["-all", "~all", "+all", "?all"])
    if not has_all:
        findings.append({
            "severity": "medium",
            "check": "SPF",
            "message": "SPF missing 'all' mechanism (defaults to +all)",
            "fix": "Append '~all' or '-all' to explicitly handle unauthorized senders",
            "raw": spf
        })
    elif "?all" in spf:
        findings.append({
            "severity": "medium",
            "check": "SPF",
            "message": "SPF uses '?all' (neutral - no policy)",
            "fix": "Change '?all' to '~all' (softfail) or '-all' (hardfail)",
            "raw": spf
        })
    elif "~all" in spf:
        findings.append({
            "severity": "info",
            "check": "SPF",
            "message": "SPF uses '~all' (softfail - OK)",
            "fix": "Consider '-all' (hardfail) if all senders are known",
            "raw": spf
        })

    # Count DNS lookups recursively
    lookup_count, loop_detected = count_spf_lookups(spf, domain, resolver, set())
    if loop_detected:
        findings.append({
            "severity": "high",
            "check": "SPF",
            "message": "SPF include/redirect loop detected",
            "fix": "Remove circular include: or redirect= references in SPF record chain",
            "raw": spf
        })
    if lookup_count > 10:
        findings.append({
            "severity": "high",
            "check": "SPF",
            "message": f"SPF DNS lookup count is {lookup_count} (exceeds limit of 10)",
            "fix": "Reduce 'include:', 'a', 'mx', 'ptr', 'exists:', 'redirect=' mechanisms",
            "raw": spf
        })

    return findings


def count_spf_lookups(spf: str, domain: str, resolver: Callable[[str, str], List[str]], visited: Set[str]) -> Tuple[int, bool]:
    """Recursively count DNS lookups in SPF record. Guards against loops.
    Returns (count, loop_detected).
    """
    count = 0
    loop_detected = False
    parts = spf.split()
    for part in parts:
        if part.startswith("include:"):
            target = part[8:]
            if target in visited:
                loop_detected = True
                continue  # Loop guard
            visited.add(target)
            count += 1
            # Follow include target
            target_records = resolver(target, "TXT")
            for tr in target_records:
                if tr.startswith("v=spf1"):
                    sub_count, sub_loop = count_spf_lookups(tr, target, resolver, visited)
                    count += sub_count
                    loop_detected = loop_detected or sub_loop
        elif part.startswith("redirect="):
            target = part[9:]
            if target in visited:
                loop_detected = True
                continue
            visited.add(target)
            count += 1
            target_records = resolver(target, "TXT")
            for tr in target_records:
                if tr.startswith("v=spf1"):
                    sub_count, sub_loop = count_spf_lookups(tr, target, resolver, visited)
                    count += sub_count
                    loop_detected = loop_detected or sub_loop
        elif part.startswith(("a:", "mx:", "ptr:", "exists:")):
            count += 1
        elif part in ("a", "mx", "ptr"):
            count += 1
        # ip4, ip6, all do not count
    return count, loop_detected


# ─── DMARC Checking ─────────────────────────────────────────────────────────
def check_dmarc(domain: str, resolver: Callable[[str, str], List[str]]) -> List[Dict[str, Any]]:
    """Check DMARC record for a domain."""
    findings = []
    dmarc_records = resolver(f"_dmarc.{domain}", "TXT")
    dmarc_records = [r for r in dmarc_records if r.startswith("v=DMARC1")]

    if not dmarc_records:
        findings.append({
            "severity": "high",
            "check": "DMARC",
            "message": "DMARC record missing",
            "fix": "Add a TXT record at _dmarc.DOMAIN with 'v=DMARC1; p=quarantine; rua=mailto:...'",
            "raw": ""
        })
        return findings

    if len(dmarc_records) > 1:
        findings.append({
            "severity": "high",
            "check": "DMARC",
            "message": f"Multiple DMARC records found ({len(dmarc_records)})",
            "fix": "Consolidate into a single DMARC record",
            "raw": " | ".join(dmarc_records)
        })
        return findings

    dmarc = dmarc_records[0]
    findings.append({
        "severity": "info",
        "check": "DMARC",
        "message": f"DMARC record: {dmarc}",
        "fix": "Verify policy and reporting addresses",
        "raw": dmarc
    })

    # Parse policy
    p_match = re.search(r"p=(\w+)", dmarc)
    if p_match:
        policy = p_match.group(1)
        if policy == "none":
            findings.append({
                "severity": "medium",
                "check": "DMARC",
                "message": "DMARC policy is 'p=none' (monitoring only)",
                "fix": "Change to 'p=quarantine' or 'p=reject' to enforce protection",
                "raw": dmarc
            })
    else:
        findings.append({
            "severity": "medium",
            "check": "DMARC",
            "message": "DMARC missing 'p=' policy tag",
            "fix": "Add 'p=quarantine' or 'p=reject' to the DMARC record",
            "raw": dmarc
        })

    # Check rua
    if "rua=" not in dmarc:
        findings.append({
            "severity": "low",
            "check": "DMARC",
            "message": "DMARC missing 'rua' (aggregate reporting address)",
            "fix": "Add 'rua=mailto:dmarc@yourdomain.com' to receive reports",
            "raw": dmarc
        })

    return findings


# ─── DKIM Checking ──────────────────────────────────────────────────────────
def check_dkim(domain: str, resolver: Callable[[str, str], List[str]], selectors: List[str]) -> List[Dict[str, Any]]:
    """Check DKIM records for given selectors."""
    findings = []
    found_any = False

    for selector in selectors:
        name = f"{selector}._domainkey.{domain}"
        txt_records = resolver(name, "TXT")
        dkim_records = [r for r in txt_records if r.startswith("v=DKIM1") or "p=" in r]

        for record in dkim_records:
            found_any = True
            # Check for revoked key (empty p=)
            p_match = re.search(r'p=([^;]*)', record)
            if p_match and not p_match.group(1).strip():
                findings.append({
                    "severity": "medium",
                    "check": "DKIM",
                    "message": f"DKIM key for selector '{selector}' is revoked (empty p=)",
                    "fix": "Generate a new DKIM key pair and update the DNS record",
                    "raw": record
                })
            else:
                findings.append({
                    "severity": "info",
                    "check": "DKIM",
                    "message": f"DKIM found for selector '{selector}'",
                    "fix": "Verify the key matches your email provider's current key",
                    "raw": record
                })

    if not found_any:
        findings.append({
            "severity": "medium",
            "check": "DKIM",
            "message": "No DKIM found on common selectors; check your provider's selector",
            "fix": "Ask your email provider for the correct DKIM selector and publish the key",
            "raw": ""
        })

    return findings


# ─── MX Checking ────────────────────────────────────────────────────────────
def check_mx(domain: str, resolver: Callable[[str, str], List[str]]) -> List[Dict[str, Any]]:
    """Check MX records for a domain."""
    findings = []
    mx_records = resolver(domain, "MX")

    if not mx_records:
        findings.append({
            "severity": "high",
            "check": "MX",
            "message": "MX records missing - domain cannot receive email",
            "fix": "Add MX records pointing to your mail server(s)",
            "raw": ""
        })
    else:
        findings.append({
            "severity": "info",
            "check": "MX",
            "message": f"MX records found: {', '.join(mx_records)}",
            "fix": "Verify these point to your current mail provider",
            "raw": " | ".join(mx_records)
        })

    return findings


# ─── Reporting ──────────────────────────────────────────────────────────────
def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Sort findings by severity: high > medium > low > info."""
    return sorted(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))


def format_text(findings: List[Dict[str, Any]], domain: str) -> str:
    """Format findings as plain text report."""
    lines = [f"\nEmail Auth Report for {domain}", "=" * 50]
    for f in findings:
        sev = f["severity"].upper()
        lines.append(f"\n[{sev}] {f['check']}: {f['message']}")
        lines.append(f"    Fix: {f['fix']}")
        if f.get("raw"):
            lines.append(f"    Raw: {f['raw']}")
    return "\n".join(lines)


def format_json(findings: List[Dict[str, Any]]) -> str:
    """Format findings as JSON."""
    return json.dumps(findings, indent=2)


# ─── Main Orchestration ─────────────────────────────────────────────────────
def run_checks(domain: str, resolver: Callable[[str, str], List[str]], selectors: List[str]) -> List[Dict[str, Any]]:
    """Run all checks for a domain and return combined findings."""
    all_findings = []
    all_findings.extend(check_spf(domain, resolver))
    all_findings.extend(check_dmarc(domain, resolver))
    all_findings.extend(check_dkim(domain, resolver, selectors))
    all_findings.extend(check_mx(domain, resolver))
    return sort_findings(all_findings)


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point. Returns exit code: 0 clean, 1 high findings, 2 usage or lookup error."""
    parser = argparse.ArgumentParser(description="Audit SPF, DKIM, DMARC and MX for one or more domains.")
    parser.add_argument("domains", nargs="*", help="domain(s) to check")
    parser.add_argument("--selectors", default="", help="extra DKIM selectors, comma-separated")
    parser.add_argument("--json", action="store_true", help="output JSON")
    parser.add_argument("--demo", action="store_true", help="run against built-in fake records")
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)

    if args.demo:
        domains, resolver = ["example-dental.test"], demo_resolver
    elif args.domains:
        domains, resolver = args.domains, resolve_doh
    else:
        parser.print_usage(sys.stderr)
        return 2
    extra = [s.strip() for s in args.selectors.split(",") if s.strip()]
    selectors = DEFAULT_SELECTORS + [s for s in extra if s not in DEFAULT_SELECTORS]

    code = 0
    results = {}
    for domain in domains:
        try:
            findings = run_checks(domain, resolver, selectors)
        except DNSLookupError as exc:
            print(f"ERROR: {domain}: {exc}. Nothing reported for this domain.", file=sys.stderr)
            code = 2
            continue
        results[domain] = findings
        if not args.json:
            print(format_text(findings, domain))
        if code == 0 and any(f["severity"] == "high" for f in findings):
            code = 1
    if args.json:
        print(json.dumps(results, indent=2) if len(domains) > 1 else format_json(results.get(domains[0], [])))
    return code


if __name__ == "__main__":
    sys.exit(main())