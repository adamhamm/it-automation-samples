#!/usr/bin/env python3
"""Unit tests for dmarc_check.py - stdlib unittest only."""

import unittest
import json
import sys
from io import StringIO
from unittest.mock import patch

# Import the module under test
import dmarc_check


class TestResolve(unittest.TestCase):
    """Test the resolver function and DNS-over-HTTPS parsing."""

    def test_split_txt_chunks_joined(self):
        """TXT records split into multiple quoted chunks must be joined."""
        # Simulate split chunks: "v=spf1 " and "include:_spf.google.com ~all"
        data = '"v=spf1 " "include:_spf.google.com ~all"'
        self.assertEqual(dmarc_check._txt_from_answer(data), "v=spf1 include:_spf.google.com ~all")

    def test_unrelated_txt_record_not_merged_into_spf(self):
        """A verification TXT next to SPF must stay a separate record."""
        records = {("example.com", "TXT"): ["v=spf1 include:_spf.google.com ~all",
                                           "google-site-verification=abc123"]}
        findings = dmarc_check.check_spf("example.com", lambda n, t: records.get((n, t), []))
        msgs = " ".join(f["message"] for f in findings)
        self.assertNotIn("no 'all'", msgs.lower())
        self.assertNotIn("multiple", msgs.lower())
        self.assertFalse([f for f in findings if f["severity"] in ("high", "medium")], findings)

    def test_resolver_injectable(self):
        """Resolver must be a callable taking (name, rtype) -> list[str]."""
        called = {}
        def resolver(name, rtype):
            called["name"] = name
            called["rtype"] = rtype
            return []
        dmarc_check.check_spf("test.com", resolver)
        self.assertEqual(called["name"], "test.com")
        self.assertEqual(called["rtype"], "TXT")


class TestSPF(unittest.TestCase):
    """SPF validation tests."""

    def test_missing_spf(self):
        """Missing SPF record -> high finding."""
        def resolver(name, rtype):
            return []
        findings = dmarc_check.check_spf("example.com", resolver)
        high = [f for f in findings if f["severity"] == "high" and "SPF" in f["check"]]
        self.assertTrue(any("missing" in f["message"].lower() for f in high))

    def test_two_spf_records(self):
        """More than one SPF record -> high finding."""
        def resolver(name, rtype):
            return ["v=spf1 -all", "v=spf1 ~all"]
        findings = dmarc_check.check_spf("example.com", resolver)
        high = [f for f in findings if f["severity"] == "high" and "multiple" in f["message"].lower()]
        self.assertTrue(len(high) > 0)

    def test_plus_all(self):
        """+all mechanism -> high finding."""
        def resolver(name, rtype):
            return ["v=spf1 +all"]
        findings = dmarc_check.check_spf("example.com", resolver)
        high = [f for f in findings if f["severity"] == "high" and "+all" in f["message"]]
        self.assertTrue(len(high) > 0)

    def test_question_all_or_no_all(self):
        """?all or no 'all' mechanism -> medium finding."""
        def resolver_q(name, rtype):
            return ["v=spf1 ?all"]
        def resolver_none(name, rtype):
            return ["v=spf1 ip4:1.2.3.4"]
        findings_q = dmarc_check.check_spf("example.com", resolver_q)
        findings_none = dmarc_check.check_spf("example.com", resolver_none)
        medium_q = [f for f in findings_q if f["severity"] == "medium" and "?all" in f["message"]]
        medium_none = [f for f in findings_none if f["severity"] == "medium" and "missing 'all'" in f["message"].lower()]
        self.assertTrue(len(medium_q) > 0)
        self.assertTrue(len(medium_none) > 0)

    def test_tilde_all_info(self):
        """~all -> info finding (softfail ok)."""
        def resolver(name, rtype):
            return ["v=spf1 ~all"]
        findings = dmarc_check.check_spf("example.com", resolver)
        info = [f for f in findings if f["severity"] == "info" and "~all" in f["message"]]
        self.assertTrue(len(info) > 0)

    def test_lookup_count_over_10(self):
        """DNS lookup count > 10 via nested includes -> high finding."""
        # Build a chain of 11 includes (example->a->b->c->d->e->f->g->h->i->j->k = 11)
        records = {
            ("example.com", "TXT"): ["v=spf1 include:a.example.com -all"],
            ("a.example.com", "TXT"): ["v=spf1 include:b.example.com -all"],
            ("b.example.com", "TXT"): ["v=spf1 include:c.example.com -all"],
            ("c.example.com", "TXT"): ["v=spf1 include:d.example.com -all"],
            ("d.example.com", "TXT"): ["v=spf1 include:e.example.com -all"],
            ("e.example.com", "TXT"): ["v=spf1 include:f.example.com -all"],
            ("f.example.com", "TXT"): ["v=spf1 include:g.example.com -all"],
            ("g.example.com", "TXT"): ["v=spf1 include:h.example.com -all"],
            ("h.example.com", "TXT"): ["v=spf1 include:i.example.com -all"],
            ("i.example.com", "TXT"): ["v=spf1 include:j.example.com -all"],
            ("j.example.com", "TXT"): ["v=spf1 include:k.example.com -all"],
            ("k.example.com", "TXT"): ["v=spf1 -all"],
        }
        def resolver(name, rtype):
            return records.get((name, rtype), [])
        findings = dmarc_check.check_spf("example.com", resolver)
        high = [f for f in findings if f["severity"] == "high" and "lookup" in f["message"].lower() and "10" in f["message"]]
        self.assertTrue(len(high) > 0, f"Expected high finding for lookup count > 10, got: {findings}")

    def test_include_loop_no_hang(self):
        """Include loop must not hang - guarded against recursion."""
        records = {
            ("example.com", "TXT"): ["v=spf1 include:loop.example.com -all"],
            ("loop.example.com", "TXT"): ["v=spf1 include:example.com -all"],
        }
        def resolver(name, rtype):
            return records.get((name, rtype), [])
        findings = dmarc_check.check_spf("example.com", resolver)
        # Should complete without infinite recursion and flag the loop
        high = [f for f in findings if f["severity"] == "high" and "loop" in f["message"].lower()]
        self.assertTrue(len(high) > 0)


class TestDMARC(unittest.TestCase):
    """DMARC validation tests."""

    def test_missing_dmarc(self):
        """Missing DMARC record -> high finding."""
        def resolver(name, rtype):
            if name == "_dmarc.example.com" and rtype == "TXT":
                return []
            return []
        findings = dmarc_check.check_dmarc("example.com", resolver)
        high = [f for f in findings if f["severity"] == "high" and "DMARC" in f["check"] and "missing" in f["message"].lower()]
        self.assertTrue(len(high) > 0)

    def test_dmarc_p_none(self):
        """p=none -> medium finding (monitoring only)."""
        def resolver(name, rtype):
            if name == "_dmarc.example.com" and rtype == "TXT":
                return ["v=DMARC1; p=none; rua=mailto:dmarc@example.com"]
            return []
        findings = dmarc_check.check_dmarc("example.com", resolver)
        medium = [f for f in findings if f["severity"] == "medium" and "p=none" in f["message"]]
        self.assertTrue(len(medium) > 0)

    def test_dmarc_p_quarantine_ok(self):
        """p=quarantine -> ok (no high/medium finding for policy)."""
        def resolver(name, rtype):
            if name == "_dmarc.example.com" and rtype == "TXT":
                return ["v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"]
            return []
        findings = dmarc_check.check_dmarc("example.com", resolver)
        bad = [f for f in findings if f["severity"] in ("high", "medium") and "policy" in f["message"].lower()]
        self.assertEqual(len(bad), 0)

    def test_dmarc_p_reject_ok(self):
        """p=reject -> ok."""
        def resolver(name, rtype):
            if name == "_dmarc.example.com" and rtype == "TXT":
                return ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]
            return []
        findings = dmarc_check.check_dmarc("example.com", resolver)
        bad = [f for f in findings if f["severity"] in ("high", "medium") and "policy" in f["message"].lower()]
        self.assertEqual(len(bad), 0)

    def test_dmarc_missing_rua(self):
        """Missing rua -> low finding."""
        def resolver(name, rtype):
            if name == "_dmarc.example.com" and rtype == "TXT":
                return ["v=DMARC1; p=reject"]
            return []
        findings = dmarc_check.check_dmarc("example.com", resolver)
        low = [f for f in findings if f["severity"] == "low" and "rua" in f["message"].lower()]
        self.assertTrue(len(low) > 0)

    def test_multiple_dmarc_records(self):
        """More than one DMARC record -> high finding."""
        def resolver(name, rtype):
            if name == "_dmarc.example.com" and rtype == "TXT":
                return ["v=DMARC1; p=none", "v=DMARC1; p=reject"]
            return []
        findings = dmarc_check.check_dmarc("example.com", resolver)
        high = [f for f in findings if f["severity"] == "high" and "multiple" in f["message"].lower()]
        self.assertTrue(len(high) > 0)


class TestDKIM(unittest.TestCase):
    """DKIM validation tests."""

    def test_dkim_found_on_selector1(self):
        """DKIM found on selector1 -> ok (no high/medium for missing)."""
        def resolver(name, rtype):
            if name == "selector1._domainkey.example.com" and rtype == "TXT":
                return ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"]
            return []
        findings = dmarc_check.check_dkim("example.com", resolver, ["selector1"])
        missing = [f for f in findings if f["severity"] == "medium" and "no DKIM" in f["message"]]
        self.assertEqual(len(missing), 0)

    def test_dkim_revoked_empty_p(self):
        """p= with empty value -> revoked key (medium)."""
        def resolver(name, rtype):
            if name == "selector1._domainkey.example.com" and rtype == "TXT":
                return ["v=DKIM1; k=rsa; p="]
            return []
        findings = dmarc_check.check_dkim("example.com", resolver, ["selector1"])
        medium = [f for f in findings if f["severity"] == "medium" and "revoked" in f["message"].lower()]
        self.assertTrue(len(medium) > 0)

    def test_no_dkim_on_common_selectors(self):
        """No selector found -> medium finding about common selectors."""
        def resolver(name, rtype):
            return []
        findings = dmarc_check.check_dkim("example.com", resolver, ["google", "selector1", "selector2"])
        medium = [f for f in findings if f["severity"] == "medium" and "no dkim found on common selectors" in f["message"].lower()]
        self.assertTrue(len(medium) > 0)


class TestMX(unittest.TestCase):
    """MX validation tests."""

    def test_mx_missing(self):
        """No MX records -> high finding."""
        def resolver(name, rtype):
            if name == "example.com" and rtype == "MX":
                return []
            return []
        findings = dmarc_check.check_mx("example.com", resolver)
        high = [f for f in findings if f["severity"] == "high" and "MX" in f["check"] and "missing" in f["message"].lower()]
        self.assertTrue(len(high) > 0)


class TestReportAndCLI(unittest.TestCase):
    """Report sorting, JSON output, exit codes."""

    def test_findings_sorted_high_medium_low_info(self):
        """Findings sorted high > medium > low > info."""
        findings = [
            {"severity": "info", "check": "Test", "message": "info msg", "fix": "fix"},
            {"severity": "high", "check": "Test", "message": "high msg", "fix": "fix"},
            {"severity": "low", "check": "Test", "message": "low msg", "fix": "fix"},
            {"severity": "medium", "check": "Test", "message": "medium msg", "fix": "fix"},
        ]
        sorted_findings = dmarc_check.sort_findings(findings)
        severities = [f["severity"] for f in sorted_findings]
        self.assertEqual(severities, ["high", "medium", "low", "info"])

    def test_json_output_parses(self):
        """--json outputs valid JSON with same findings."""
        def resolver(name, rtype):
            if name == "example.com" and rtype == "TXT":
                return ["v=spf1 -all"]
            if name == "_dmarc.example.com" and rtype == "TXT":
                return ["v=DMARC1; p=reject; rua=mailto:d@example.com"]
            if name.endswith("._domainkey.example.com") and rtype == "TXT":
                return ["v=DKIM1; p=abc"]
            if name == "example.com" and rtype == "MX":
                return ["mail.example.com"]
            return []
        findings = dmarc_check.run_checks("example.com", resolver, [])
        json_str = dmarc_check.format_json(findings)
        parsed = json.loads(json_str)
        self.assertIsInstance(parsed, list)
        self.assertEqual(len(parsed), len(findings))

    def test_exit_code_0_no_high(self):
        """Exit code 0 if no high findings."""
        def resolver(name, rtype):
            if name == "example.com" and rtype == "TXT":
                return ["v=spf1 ~all"]
            if name == "_dmarc.example.com" and rtype == "TXT":
                return ["v=DMARC1; p=quarantine; rua=mailto:d@example.com"]
            if name.endswith("._domainkey.example.com") and rtype == "TXT":
                return ["v=DKIM1; p=abc"]
            if name == "example.com" and rtype == "MX":
                return ["mail.example.com"]
            return []
        with patch.object(sys, 'argv', ['dmarc_check.py', 'example.com']):
            with patch('dmarc_check.resolve_doh', resolver):
                code = dmarc_check.main()
        self.assertEqual(code, 0)

    def test_exit_code_1_high_exists(self):
        """Exit code 1 if any high finding exists."""
        def resolver(name, rtype):
            return []  # Missing SPF = high
        with patch.object(sys, 'argv', ['dmarc_check.py', 'example.com']):
            with patch('dmarc_check.resolve_doh', resolver):
                code = dmarc_check.main()
        self.assertEqual(code, 1)

    def test_exit_code_2_usage_error(self):
        """Exit code 2 on usage error (no domain)."""
        with patch.object(sys, 'argv', ['dmarc_check.py']):
            code = dmarc_check.main()
        self.assertEqual(code, 2)


class TestLookupFailures(unittest.TestCase):
    """A failed DNS query must not be reported as a missing record."""

    def test_network_error_raises(self):
        import urllib.error
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            with self.assertRaises(dmarc_check.DNSLookupError):
                dmarc_check.resolve_doh("example.com", "TXT")

    def test_servfail_raises(self):
        import io
        body = io.BytesIO(b'{"Status": 2}')
        with patch("urllib.request.urlopen", return_value=body):
            with self.assertRaises(dmarc_check.DNSLookupError):
                dmarc_check.resolve_doh("example.com", "TXT")

    def test_nxdomain_is_empty_not_error(self):
        import io
        with patch("urllib.request.urlopen", return_value=io.BytesIO(b'{"Status": 3}')):
            self.assertEqual(dmarc_check.resolve_doh("nope.example", "TXT"), [])

    def test_main_exit_2_on_lookup_failure(self):
        def broken(name, rtype):
            raise dmarc_check.DNSLookupError("down")
        with patch("dmarc_check.resolve_doh", broken), patch("sys.stdout"), patch("sys.stderr"):
            self.assertEqual(dmarc_check.main(["example.com"]), 2)


class TestCli(unittest.TestCase):
    def test_every_domain_is_checked(self):
        seen = set()
        def resolver(name, rtype):
            seen.add(name)
            return []
        with patch("dmarc_check.resolve_doh", resolver), patch("sys.stdout"):
            dmarc_check.main(["a.example", "b.example"])
        self.assertIn("a.example", seen)
        self.assertIn("b.example", seen)

    def test_selectors_space_form_is_not_a_domain(self):
        seen = set()
        def resolver(name, rtype):
            seen.add(name)
            return []
        with patch("dmarc_check.resolve_doh", resolver), patch("sys.stdout"):
            dmarc_check.main(["a.example", "--selectors", "mysel"])
        self.assertIn("mysel._domainkey.a.example", seen)
        self.assertNotIn("mysel", seen)


class TestDemoMode(unittest.TestCase):
    """Demo mode with built-in fake records."""

    def test_demo_runs_without_network(self):
        """--demo runs against built-in fake records for example-dental.test."""
        with patch.object(sys, 'argv', ['dmarc_check.py', '--demo']):
            with patch('sys.stdout', new_callable=StringIO) as mock_stdout:
                code = dmarc_check.main()
        output = mock_stdout.getvalue()
        self.assertEqual(code, 1)  # Demo domain has high findings
        self.assertIn("example-dental.test", output)
        self.assertIn("HIGH", output.upper())


if __name__ == "__main__":
    unittest.main(verbosity=2)