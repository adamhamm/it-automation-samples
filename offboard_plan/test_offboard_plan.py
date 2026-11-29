#!/usr/bin/env python3
"""Tests for offboard_plan.py - stdlib unittest only."""

import unittest
import sys
import os
import subprocess
import tempfile
import csv

# Import the module under test
sys.path.insert(0, os.path.dirname(__file__))
import offboard_plan


class TestValidation(unittest.TestCase):
    """Validation error cases - all errors reported together with row numbers."""

    def run_validation(self, rows):
        """Helper: write rows to temp CSV, run validation, return error lines."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['action', 'email', 'first_name', 'last_name', 'manager_email', 'ou', 'groups', 'license_sku', 'last_day'])
            writer.writerows(rows)
            csv_path = f.name
        try:
            result = subprocess.run(
                [sys.executable, 'offboard_plan.py', csv_path],
                capture_output=True, text=True, cwd=os.path.dirname(__file__)
            )
            return result.returncode, result.stderr.strip().split('\n') if result.stderr else []
        finally:
            os.unlink(csv_path)

    def test_unknown_action(self):
        rows = [['invalid', 'user@example.com', 'John', 'Doe', '', '/OU', '', '', '']]
        code, errors = self.run_validation(rows)
        self.assertEqual(code, 2)
        self.assertTrue(any('row 1' in e.lower() and 'unknown action' in e.lower() for e in errors))

    def test_invalid_email(self):
        rows = [['leave', 'not-an-email', 'John', 'Doe', 'mgr@example.com', '/OU', '', '', '2024-01-01']]
        code, errors = self.run_validation(rows)
        self.assertEqual(code, 2)
        self.assertTrue(any('row 1' in e.lower() and 'invalid email' in e.lower() for e in errors))

    def test_leaver_without_manager(self):
        rows = [['leave', 'user@example.com', 'John', 'Doe', '', '/OU', '', '', '2024-01-01']]
        code, errors = self.run_validation(rows)
        self.assertEqual(code, 2)
        self.assertTrue(any('row 1' in e.lower() and 'manager' in e.lower() for e in errors))

    def test_leaver_manager_also_leaver(self):
        rows = [
            ['leave', 'user1@example.com', 'John', 'Doe', 'mgr@example.com', '/OU', '', '', '2024-01-01'],
            ['leave', 'mgr@example.com', 'Jane', 'Smith', 'other@example.com', '/OU', '', '', '2024-01-01'],
        ]
        code, errors = self.run_validation(rows)
        self.assertEqual(code, 2)
        self.assertTrue(any('manager' in e.lower() and 'also a leaver' in e.lower() for e in errors))

    def test_duplicate_email(self):
        rows = [
            ['leave', 'user@example.com', 'John', 'Doe', 'mgr@example.com', '/OU', '', '', '2024-01-01'],
            ['leave', 'user@example.com', 'Jane', 'Smith', 'mgr2@example.com', '/OU', '', '', '2024-01-01'],
        ]
        code, errors = self.run_validation(rows)
        self.assertEqual(code, 2)
        self.assertTrue(any('duplicate' in e.lower() and 'user@example.com' in e for e in errors))

    def test_joiner_without_ou(self):
        rows = [['join', 'user@example.com', 'John', 'Doe', '', '', 'group1', '', '']]
        code, errors = self.run_validation(rows)
        self.assertEqual(code, 2)
        self.assertTrue(any('row 1' in e.lower() and 'ou' in e.lower() for e in errors))

    def test_all_errors_reported_together(self):
        """Multiple errors across rows should all be reported."""
        rows = [
            ['invalid', 'bad1@example.com', 'A', 'B', '', '/OU', '', '', ''],
            ['leave', 'bad2', 'C', 'D', '', '/OU', '', '', '2024-01-01'],
            ['join', 'bad3@example.com', 'E', 'F', '', '', 'g1', '', ''],
        ]
        code, errors = self.run_validation(rows)
        self.assertEqual(code, 2)
        # Should have at least 3 error lines (one per row)
        error_lines = [e for e in errors if e.strip()]
        self.assertGreaterEqual(len(error_lines), 3)


class TestLeaverOutput(unittest.TestCase):
    """Leaver steps appear in exact order; suspend first; shell-quoted."""

    def run_plan(self, rows):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['action', 'email', 'first_name', 'last_name', 'manager_email', 'ou', 'groups', 'license_sku', 'last_day'])
            writer.writerows(rows)
            csv_path = f.name
        try:
            result = subprocess.run(
                [sys.executable, 'offboard_plan.py', csv_path],
                capture_output=True, text=True, cwd=os.path.dirname(__file__)
            )
            return result.returncode, result.stdout
        finally:
            os.unlink(csv_path)

    def test_leaver_steps_order(self):
        rows = [['leave', 'user@example.com', 'John', 'Doe', 'mgr@example.com', '/OU', 'g1;g2', '', '2024-01-01']]
        code, output = self.run_plan(rows)
        self.assertEqual(code, 0)
        lines = [l for l in output.split('\n') if l.strip() and not l.startswith('#')]
        # Extract just the gam commands in order
        gam_lines = [l for l in lines if l.startswith('gam ')]
        expected_order = [
            'gam update user',
            'gam update user',
            'gam user',
            'gam user',
            'gam user',
            'gam create datatransfer',
            'gam user',
            'gam user',
            'gam update mobile',
            'gam update user',
        ]
        for i, expected in enumerate(expected_order):
            self.assertTrue(gam_lines[i].startswith(expected), f"Step {i}: expected {expected}, got {gam_lines[i]}")

    def test_suspend_is_first_command(self):
        rows = [['leave', 'user@example.com', 'John', 'Doe', 'mgr@example.com', '/OU', '', '', '2024-01-01']]
        code, output = self.run_plan(rows)
        self.assertEqual(code, 0)
        gam_lines = [l for l in output.split('\n') if l.startswith('gam ')]
        self.assertTrue(gam_lines[0].startswith('gam update user'), "First command should be suspend")
        self.assertIn('suspended on', gam_lines[0])

    def test_shell_quoting_with_spaces_and_quotes(self):
        # Test joiner where first/last name are used in gam create user command
        rows = [['join', 'user@example.com', "John", "O'Brien", '', '/OU', 'group1', '', '']]
        code, output = self.run_plan(rows)
        self.assertEqual(code, 0)
        # Verify shlex.quote was used - the name should be safely quoted
        # shlex.quote("O'Brien") produces 'O'"'"Brien'
        self.assertIn("'O'\"'\"'Brien'", output)

    def test_vacation_delegate_note_present(self):
        rows = [['leave', 'user@example.com', 'John', 'Doe', 'mgr@example.com', '/OU', '', '', '2024-01-01']]
        code, output = self.run_plan(rows)
        self.assertEqual(code, 0)
        self.assertIn('NOTE: verify vacation/delegate behaviour on suspended users', output)


class TestJoinerOutput(unittest.TestCase):
    """Joiner: one group command per group; license only when set."""

    def run_plan(self, rows):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['action', 'email', 'first_name', 'last_name', 'manager_email', 'ou', 'groups', 'license_sku', 'last_day'])
            writer.writerows(rows)
            csv_path = f.name
        try:
            result = subprocess.run(
                [sys.executable, 'offboard_plan.py', csv_path],
                capture_output=True, text=True, cwd=os.path.dirname(__file__)
            )
            return result.returncode, result.stdout
        finally:
            os.unlink(csv_path)

    def test_joiner_group_commands_per_group(self):
        rows = [['join', 'user@example.com', 'John', 'Doe', '', '/Sales', 'group1;group2;group3', '', '']]
        code, output = self.run_plan(rows)
        self.assertEqual(code, 0)
        group_lines = [l for l in output.split('\n') if 'update group' in l and 'add member' in l]
        self.assertEqual(len(group_lines), 3, f"Expected 3 group commands, got {len(group_lines)}")

    def test_joiner_license_only_when_set(self):
        rows_with = [['join', 'user@example.com', 'John', 'Doe', '', '/Sales', 'group1', 'Google-Workspace-Business-Starter', '']]
        rows_without = [['join', 'user@example.com', 'John', 'Doe', '', '/Sales', 'group1', '', '']]
        code, out_with = self.run_plan(rows_with)
        code, out_without = self.run_plan(rows_without)
        self.assertIn('add license', out_with)
        self.assertNotIn('add license', out_without)


class TestOutputStructure(unittest.TestCase):
    """Output begins with set -euo pipefail; no subprocess import."""

    def run_plan(self, rows):
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['action', 'email', 'first_name', 'last_name', 'manager_email', 'ou', 'groups', 'license_sku', 'last_day'])
            writer.writerows(rows)
            csv_path = f.name
        try:
            result = subprocess.run(
                [sys.executable, 'offboard_plan.py', csv_path],
                capture_output=True, text=True, cwd=os.path.dirname(__file__)
            )
            return result.returncode, result.stdout
        finally:
            os.unlink(csv_path)

    def test_starts_with_set_euopipefail(self):
        rows = [['join', 'user@example.com', 'John', 'Doe', '', '/Sales', 'group1', '', '']]
        code, output = self.run_plan(rows)
        self.assertEqual(code, 0)
        first_non_comment = next(l for l in output.split('\n') if l.strip() and not l.startswith('#'))
        self.assertEqual(first_non_comment.strip(), 'set -euo pipefail')

    def test_no_subprocess_import(self):
        """Module source should not import subprocess."""
        with open(os.path.join(os.path.dirname(__file__), 'offboard_plan.py')) as f:
            source = f.read()
        self.assertNotIn('import subprocess', source)
        self.assertNotIn('from subprocess', source)


if __name__ == '__main__':
    unittest.main(verbosity=2)