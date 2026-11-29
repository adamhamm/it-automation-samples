#!/usr/bin/env python3
"""
Tests for asset_reconcile.py
Run with: python3 -m unittest -v test_asset_reconcile
"""
import unittest
import csv
import tempfile
import os
import sys
from io import StringIO
from datetime import datetime, timedelta

# Import the module under test
sys.path.insert(0, os.path.dirname(__file__))
import asset_reconcile


class TestDateParsing(unittest.TestCase):
    """Test that all three date formats parse correctly."""

    def test_iso_format(self):
        dt = asset_reconcile.parse_date("2026-11-28T10:30:00Z")
        self.assertEqual(dt, datetime(2026, 11, 28, 10, 30, 0))

    def test_standard_format(self):
        dt = asset_reconcile.parse_date("2026-11-28 10:30:00")
        self.assertEqual(dt, datetime(2026, 11, 28, 10, 30, 0))

    def test_us_format(self):
        dt = asset_reconcile.parse_date("11/28/2026 10:30:00 AM")
        self.assertEqual(dt, datetime(2026, 11, 28, 10, 30, 0))

    def test_us_format_pm(self):
        dt = asset_reconcile.parse_date("11/28/2026 02:30:00 PM")
        self.assertEqual(dt, datetime(2026, 11, 28, 14, 30, 0))

    def test_invalid_date_returns_none(self):
        dt = asset_reconcile.parse_date("not-a-date")
        self.assertIsNone(dt)


class TestSerialNormalisation(unittest.TestCase):
    """Test serial number normalisation."""

    def test_spaces_and_case(self):
        self.assertEqual(asset_reconcile.normalise_serial(" abc 123 "), "ABC123")
        self.assertEqual(asset_reconcile.normalise_serial("ABC123"), "ABC123")
        self.assertEqual(asset_reconcile.normalise_serial("abc123"), "ABC123")

    def test_empty_serial(self):
        self.assertEqual(asset_reconcile.normalise_serial(""), "")
        self.assertEqual(asset_reconcile.normalise_serial("   "), "")


class TestEncryptedParsing(unittest.TestCase):
    """Test encrypted field parsing."""

    def test_true_values(self):
        self.assertTrue(asset_reconcile.parse_encrypted("True"))
        self.assertTrue(asset_reconcile.parse_encrypted("true"))
        self.assertTrue(asset_reconcile.parse_encrypted("Yes"))
        self.assertTrue(asset_reconcile.parse_encrypted("yes"))

    def test_false_values(self):
        self.assertFalse(asset_reconcile.parse_encrypted("False"))
        self.assertFalse(asset_reconcile.parse_encrypted("false"))
        self.assertFalse(asset_reconcile.parse_encrypted("No"))
        self.assertFalse(asset_reconcile.parse_encrypted("no"))


class TestFindingGeneration(unittest.TestCase):
    """Test each finding type is generated correctly."""

    def setUp(self):
        self.today = datetime(2026, 11, 28)
        self.args = type('Args', (), {
            'stale_days': 30,
            'warranty_days': 60,
            'today': self.today,
        })()

    def make_intune_row(self, **kwargs):
        defaults = {
            'Device name': 'TEST-DEVICE',
            'Serial number': 'SN123',
            'Primary user UPN': 'user@test.com',
            'Last check-in': '2026-11-20 10:00:00',
            'Compliance': 'Compliant',
            'Encrypted': 'True',
            'OS': 'Windows 10',
            'OS version': '21H2',
            'Ownership': 'Corporate',
        }
        defaults.update(kwargs)
        return defaults

    def make_register_row(self, **kwargs):
        defaults = {
            'asset_tag': 'AT001',
            'serial': 'SN123',
            'assigned_user': 'user@test.com',
            'model': 'Dell Latitude',
            'purchase_date': '2024-01-15',
            'warranty_end': '2027-01-15',
            'status': 'active',
        }
        defaults.update(kwargs)
        return defaults

    def test_high_intune_not_in_register(self):
        """Device in Intune but not in register -> high."""
        intune = [self.make_intune_row()]
        register = []
        findings = asset_reconcile.reconcile(intune, register, self.args)
        high = [f for f in findings if f[0] == 'high']
        self.assertEqual(len(high), 1)
        self.assertIn('not in register', high[0][3].lower())

    def test_high_not_encrypted(self):
        """Encrypted is false -> high."""
        intune = [self.make_intune_row(Encrypted='False')]
        register = [self.make_register_row()]
        findings = asset_reconcile.reconcile(intune, register, self.args)
        high = [f for f in findings if f[0] == 'high']
        self.assertEqual(len(high), 1)
        self.assertIn('not encrypted', high[0][3].lower())

    def test_high_non_compliant(self):
        """Compliance not 'Compliant' -> high."""
        intune = [self.make_intune_row(Compliance='NonCompliant')]
        register = [self.make_register_row()]
        findings = asset_reconcile.reconcile(intune, register, self.args)
        high = [f for f in findings if f[0] == 'high']
        self.assertEqual(len(high), 1)
        self.assertIn('non-compliant', high[0][3].lower())

    def test_medium_active_not_in_intune(self):
        """Active register asset not in Intune -> medium."""
        intune = []
        register = [self.make_register_row()]
        findings = asset_reconcile.reconcile(intune, register, self.args)
        medium = [f for f in findings if f[0] == 'medium']
        self.assertEqual(len(medium), 1)
        self.assertIn('not seen in intune', medium[0][3].lower())

    def test_medium_stale_checkin(self):
        """Last check-in older than --stale-days -> medium."""
        old_date = (self.today - timedelta(days=45)).strftime('%Y-%m-%d %H:%M:%S')
        intune = [self.make_intune_row(**{'Last check-in': old_date})]
        register = [self.make_register_row()]
        findings = asset_reconcile.reconcile(intune, register, self.args)
        medium = [f for f in findings if f[0] == 'medium']
        self.assertEqual(len(medium), 1)
        self.assertIn('stale', medium[0][3].lower())

    def test_medium_user_mismatch(self):
        """Register assigned_user differs from Intune Primary user UPN -> medium."""
        intune = [self.make_intune_row(**{'Primary user UPN': 'user1@test.com'})]
        register = [self.make_register_row(assigned_user='user2@test.com')]
        findings = asset_reconcile.reconcile(intune, register, self.args)
        medium = [f for f in findings if f[0] == 'medium']
        self.assertEqual(len(medium), 1)
        self.assertIn('user mismatch', medium[0][3].lower())

    def test_medium_user_mismatch_case_insensitive(self):
        """User mismatch is case-insensitive."""
        intune = [self.make_intune_row(**{'Primary user UPN': 'USER@TEST.COM'})]
        register = [self.make_register_row(assigned_user='user@test.com')]
        findings = asset_reconcile.reconcile(intune, register, self.args)
        medium = [f for f in findings if f[0] == 'medium']
        self.assertEqual(len(medium), 0)

    def test_low_warranty_expiring(self):
        """Warranty within --warranty-days -> low."""
        soon = (self.today + timedelta(days=30)).strftime('%Y-%m-%d')
        intune = [self.make_intune_row()]
        register = [self.make_register_row(warranty_end=soon)]
        findings = asset_reconcile.reconcile(intune, register, self.args)
        low = [f for f in findings if f[0] == 'low']
        self.assertEqual(len(low), 1)
        self.assertIn('warranty', low[0][3].lower())

    def test_medium_warranty_expired(self):
        """Warranty already expired -> medium."""
        past = (self.today - timedelta(days=10)).strftime('%Y-%m-%d')
        intune = [self.make_intune_row()]
        register = [self.make_register_row(warranty_end=past)]
        findings = asset_reconcile.reconcile(intune, register, self.args)
        medium = [f for f in findings if f[0] == 'medium']
        self.assertEqual(len(medium), 1)
        self.assertIn('warranty', medium[0][3].lower())

    def test_high_retired_but_checking_in(self):
        """Retired register asset still checking in to Intune -> high."""
        intune = [self.make_intune_row(**{'Last check-in': '2026-11-27 10:00:00'})]
        register = [self.make_register_row(status='retired')]
        findings = asset_reconcile.reconcile(intune, register, self.args)
        high = [f for f in findings if f[0] == 'high']
        self.assertEqual(len(high), 1)
        self.assertIn('retired', high[0][3].lower())

    def test_spare_missing_not_finding(self):
        """Spare register asset missing from Intune -> NOT a finding."""
        intune = []
        register = [self.make_register_row(status='spare')]
        findings = asset_reconcile.reconcile(intune, register, self.args)
        self.assertEqual(len(findings), 0)

    def test_retired_missing_not_finding(self):
        """Retired register asset missing from Intune -> NOT a finding."""
        intune = []
        register = [self.make_register_row(status='retired')]
        findings = asset_reconcile.reconcile(intune, register, self.args)
        self.assertEqual(len(findings), 0)

    def test_duplicate_serial_in_intune(self):
        """Duplicate serial in Intune -> high finding, not crash."""
        intune = [
            self.make_intune_row(**{'Device name': 'DEV1', 'Serial number': 'SN123'}),
            self.make_intune_row(**{'Device name': 'DEV2', 'Serial number': 'SN123'}),
        ]
        register = [self.make_register_row()]
        findings = asset_reconcile.reconcile(intune, register, self.args)
        high = [f for f in findings if f[0] == 'high']
        self.assertTrue(any('duplicate' in f[3].lower() for f in high))

    def test_duplicate_serial_in_register(self):
        """Duplicate serial in register -> high finding, not crash."""
        intune = [self.make_intune_row()]
        register = [
            self.make_register_row(**{'asset_tag': 'AT001', 'serial': 'SN123'}),
            self.make_register_row(**{'asset_tag': 'AT002', 'serial': 'SN123'}),
        ]
        findings = asset_reconcile.reconcile(intune, register, self.args)
        high = [f for f in findings if f[0] == 'high']
        self.assertTrue(any('duplicate' in f[3].lower() for f in high))

    def test_blank_serial_in_intune(self):
        """Blank serial in Intune -> high finding reported, not crash."""
        intune = [self.make_intune_row(**{'Serial number': '', 'Device name': 'NO-SERIAL'})]
        register = [self.make_register_row()]
        findings = asset_reconcile.reconcile(intune, register, self.args)
        high = [f for f in findings if f[0] == 'high']
        self.assertTrue(any('blank serial' in f[3].lower() or 'missing serial' in f[3].lower() for f in high))

    def test_blank_serial_in_register(self):
        """Blank serial in register -> high finding reported, not crash."""
        intune = [self.make_intune_row()]
        register = [self.make_register_row(**{'serial': '', 'asset_tag': 'NO-SERIAL'})]
        findings = asset_reconcile.reconcile(intune, register, self.args)
        high = [f for f in findings if f[0] == 'high']
        self.assertTrue(any('blank serial' in f[3].lower() or 'missing serial' in f[3].lower() for f in high))


class TestCLI(unittest.TestCase):
    """Test CLI argument parsing and exit codes."""

    def setUp(self):
        self.tempdir = tempfile.mkdtemp()
        self.intune_path = os.path.join(self.tempdir, 'intune.csv')
        self.register_path = os.path.join(self.tempdir, 'register.csv')

    def tearDown(self):
        for f in os.listdir(self.tempdir):
            os.remove(os.path.join(self.tempdir, f))
        os.rmdir(self.tempdir)

    def write_csv(self, path, rows, fieldnames):
        with open(path, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)

    def run_cli(self, args):
        """Run CLI and return (exit_code, stdout, stderr)."""
        import subprocess
        cmd = [sys.executable, 'asset_reconcile.py'] + args
        result = subprocess.run(cmd, cwd=os.path.dirname(__file__), capture_output=True, text=True)
        return result.returncode, result.stdout, result.stderr

    def test_missing_intune_file_exit_2(self):
        """Missing Intune file -> exit 2."""
        self.write_csv(self.register_path, [{'asset_tag': 'AT001', 'serial': 'SN123', 'assigned_user': 'u@t.com',
                                              'model': 'M', 'purchase_date': '2024-01-01',
                                              'warranty_end': '2027-01-01', 'status': 'active'}],
                       ['asset_tag', 'serial', 'assigned_user', 'model', 'purchase_date', 'warranty_end', 'status'])
        code, out, err = self.run_cli(['nonexistent.csv', self.register_path])
        self.assertEqual(code, 2)

    def test_missing_register_file_exit_2(self):
        """Missing register file -> exit 2."""
        self.write_csv(self.intune_path, [{'Device name': 'D', 'Serial number': 'SN123', 'Primary user UPN': 'u@t.com',
                                           'Last check-in': '2026-11-20 10:00:00', 'Compliance': 'Compliant',
                                           'Encrypted': 'True', 'OS': 'Win', 'OS version': '1', 'Ownership': 'Corp'}],
                       ['Device name', 'Serial number', 'Primary user UPN', 'Last check-in', 'Compliance',
                        'Encrypted', 'OS', 'OS version', 'Ownership'])
        code, out, err = self.run_cli([self.intune_path, 'nonexistent.csv'])
        self.assertEqual(code, 2)

    def test_missing_required_column_exit_2(self):
        """Missing required column in Intune -> exit 2 with column name."""
        self.write_csv(self.intune_path, [{'Device name': 'D', 'Serial number': 'SN123'}], ['Device name', 'Serial number'])
        self.write_csv(self.register_path, [{'asset_tag': 'AT001', 'serial': 'SN123', 'assigned_user': 'u@t.com',
                                              'model': 'M', 'purchase_date': '2024-01-01',
                                              'warranty_end': '2027-01-01', 'status': 'active'}],
                       ['asset_tag', 'serial', 'assigned_user', 'model', 'purchase_date', 'warranty_end', 'status'])
        code, out, err = self.run_cli([self.intune_path, self.register_path])
        self.assertEqual(code, 2)
        self.assertIn('Primary user UPN', err)

    def test_exit_0_no_high_findings(self):
        """Exit 0 when no high findings."""
        self.write_csv(self.intune_path, [{'Device name': 'D', 'Serial number': 'SN123', 'Primary user UPN': 'u@t.com',
                                           'Last check-in': '2026-11-27 10:00:00', 'Compliance': 'Compliant',
                                           'Encrypted': 'True', 'OS': 'Win', 'OS version': '1', 'Ownership': 'Corp'}],
                       ['Device name', 'Serial number', 'Primary user UPN', 'Last check-in', 'Compliance',
                        'Encrypted', 'OS', 'OS version', 'Ownership'])
        self.write_csv(self.register_path, [{'asset_tag': 'AT001', 'serial': 'SN123', 'assigned_user': 'u@t.com',
                                              'model': 'M', 'purchase_date': '2024-01-01',
                                              'warranty_end': '2027-01-01', 'status': 'active'}],
                       ['asset_tag', 'serial', 'assigned_user', 'model', 'purchase_date', 'warranty_end', 'status'])
        code, out, err = self.run_cli([self.intune_path, self.register_path, '--today', '2026-11-28'])
        self.assertEqual(code, 0)

    def test_exit_1_high_findings_exist(self):
        """Exit 1 when high findings exist."""
        self.write_csv(self.intune_path, [{'Device name': 'D', 'Serial number': 'SN123', 'Primary user UPN': 'u@t.com',
                                           'Last check-in': '2026-11-27 10:00:00', 'Compliance': 'NonCompliant',
                                           'Encrypted': 'True', 'OS': 'Win', 'OS version': '1', 'Ownership': 'Corp'}],
                       ['Device name', 'Serial number', 'Primary user UPN', 'Last check-in', 'Compliance',
                        'Encrypted', 'OS', 'OS version', 'Ownership'])
        self.write_csv(self.register_path, [{'asset_tag': 'AT001', 'serial': 'SN123', 'assigned_user': 'u@t.com',
                                              'model': 'M', 'purchase_date': '2024-01-01',
                                              'warranty_end': '2027-01-01', 'status': 'active'}],
                       ['asset_tag', 'serial', 'assigned_user', 'model', 'purchase_date', 'warranty_end', 'status'])
        code, out, err = self.run_cli([self.intune_path, self.register_path, '--today', '2026-11-28'])
        self.assertEqual(code, 1)

    def test_csv_output_has_header_and_rows(self):
        """--csv writes header and one row per finding."""
        csv_path = os.path.join(self.tempdir, 'findings.csv')
        self.write_csv(self.intune_path, [{'Device name': 'D', 'Serial number': 'SN123', 'Primary user UPN': 'u@t.com',
                                           'Last check-in': '2026-11-27 10:00:00', 'Compliance': 'NonCompliant',
                                           'Encrypted': 'True', 'OS': 'Win', 'OS version': '1', 'Ownership': 'Corp'}],
                       ['Device name', 'Serial number', 'Primary user UPN', 'Last check-in', 'Compliance',
                        'Encrypted', 'OS', 'OS version', 'Ownership'])
        self.write_csv(self.register_path, [{'asset_tag': 'AT001', 'serial': 'SN123', 'assigned_user': 'u@t.com',
                                              'model': 'M', 'purchase_date': '2024-01-01',
                                              'warranty_end': '2029-01-01', 'status': 'active'}],
                       ['asset_tag', 'serial', 'assigned_user', 'model', 'purchase_date', 'warranty_end', 'status'])
        code, out, err = self.run_cli([self.intune_path, self.register_path, '--today', '2026-11-28', '--csv', csv_path])
        self.assertEqual(code, 1)
        with open(csv_path) as f:
            reader = csv.reader(f)
            rows = list(reader)
        self.assertEqual(rows[0], ['severity', 'serial', 'device', 'finding', 'detail', 'suggested_fix'])
        self.assertEqual(len(rows), 2)  # header + 1 finding


if __name__ == '__main__':
    unittest.main()