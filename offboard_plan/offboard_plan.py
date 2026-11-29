#!/usr/bin/env python3
"""offboard_plan.py - Generate GAM command plans for Google Workspace leavers/joiners.

Usage: python3 offboard_plan.py people.csv [--departed-ou /Departed] [--out plan.sh]

CSV columns: action (leave|join), email, first_name, last_name, manager_email, ou, groups (semicolon-separated), license_sku (optional), last_day (YYYY-MM-DD, leavers)

This tool only generates commands. Review and test in your own tenant before running.
Command syntax follows the GAM7 documentation.
"""

import csv
import re
import shlex
import argparse
import sys
from datetime import datetime


EMAIL_REGEX = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')


def validate_email(email: str) -> bool:
    return bool(EMAIL_REGEX.match(email))


def read_and_validate(csv_path: str) -> tuple[list[dict], list[str]]:
    """Read CSV, validate all rows. Returns (valid_rows, error_messages)."""
    rows = []
    errors = []
    seen_emails = set()

    with open(csv_path, newline='') as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader, start=1):
            row_num = i
            action = row.get('action', '').strip().lower()
            email = row.get('email', '').strip().lower()
            first_name = row.get('first_name', '').strip()
            last_name = row.get('last_name', '').strip()
            manager_email = row.get('manager_email', '').strip().lower()
            ou = row.get('ou', '').strip()
            groups = row.get('groups', '').strip()
            license_sku = row.get('license_sku', '').strip()
            last_day = row.get('last_day', '').strip()

            # Unknown action
            if action not in ('leave', 'join'):
                errors.append(f"Row {row_num}: unknown action '{action}' (must be 'leave' or 'join')")
                continue

            # Invalid email
            if not validate_email(email):
                errors.append(f"Row {row_num}: invalid email '{email}'")
                continue

            # Duplicate email
            if email in seen_emails:
                errors.append(f"Row {row_num}: duplicate email '{email}'")
                continue
            seen_emails.add(email)

            if action == 'leave':
                # Leaver without manager
                if not manager_email:
                    errors.append(f"Row {row_num}: leaver '{email}' missing manager_email")
                    continue
                if not validate_email(manager_email):
                    errors.append(f"Row {row_num}: leaver '{email}' has invalid manager_email '{manager_email}'")
                    continue
                # Last day required for leavers
                if not last_day:
                    errors.append(f"Row {row_num}: leaver '{email}' missing last_day")
                    continue
                try:
                    datetime.strptime(last_day, '%Y-%m-%d')
                except ValueError:
                    errors.append(f"Row {row_num}: leaver '{email}' invalid last_day format (expected YYYY-MM-DD)")
                    continue

            if action == 'join':
                # Joiner without OU
                if not ou:
                    errors.append(f"Row {row_num}: joiner '{email}' missing ou")
                    continue

            rows.append({
                'action': action,
                'email': email,
                'first_name': first_name,
                'last_name': last_name,
                'manager_email': manager_email,
                'ou': ou,
                'groups': groups,
                'license_sku': license_sku,
                'last_day': last_day,
            })

    # Check for leaver whose manager is also a leaver in the same file
    leaver_emails = {r['email'] for r in rows if r['action'] == 'leave'}
    for row in rows:
        if row['action'] == 'leave' and row['manager_email'] in leaver_emails:
            errors.append(f"Row {rows.index(row)+1}: leaver '{row['email']}' has manager '{row['manager_email']}' who is also a leaver")

    return rows, errors


def q(val: str) -> str:
    """Shell-quote a value using shlex.quote."""
    return shlex.quote(val)


def generate_leaver_commands(row: dict, departed_ou: str) -> list[str]:
    """Generate GAM commands for a leaver in the specified order."""
    email = q(row['email'])
    manager = q(row['manager_email'])
    ou = q(departed_ou)

    cmds = [
        f"gam update user {email} suspended on",
        f"gam update user {email} password random",
        f"gam user {email} signout",
        f"gam user {email} deprovision  # revokes app passwords, backup codes and OAuth tokens",
        f"gam user {email} delete groups",
        f"gam create datatransfer {email} gdrive {manager} privacy_level shared,private",
        f'gam user {email} vacation on subject "No longer with the company" message "Please contact {manager}."',
        f"gam user {email} add delegate {manager}",
        f'gam update mobile query "email:{row["email"]}" action account_wipe  # removes company account from phones; review before running',
        f"gam update user {email} ou {ou}",
    ]
    return cmds


def generate_joiner_commands(row: dict) -> list[str]:
    """Generate GAM commands for a joiner."""
    email = q(row['email'])
    first = q(row['first_name'])
    last = q(row['last_name'])
    ou = q(row['ou'])
    groups = [g.strip() for g in row['groups'].split(';') if g.strip()]
    license_sku = row['license_sku'].strip()

    cmds = [
        f"gam create user {email} firstname {first} lastname {last} password random changepassword on org {ou}",
    ]
    for group in groups:
        cmds.append(f"gam update group {q(group)} add member user {email}")
    if license_sku:
        cmds.append(f"gam user {email} add license {q(license_sku)}")
    return cmds


def generate_plan(rows: list[dict], departed_ou: str) -> str:
    """Generate the full bash script plan."""
    lines = []
    lines.append("#!/usr/bin/env bash")
    lines.append(f"# Generated: {datetime.now().isoformat(timespec='seconds')}")
    lines.append(f"# Input file: {sys.argv[1] if len(sys.argv) > 1 else 'unknown'}")
    lines.append("#")
    lines.append("# Command syntax follows the GAM7 documentation.")
    lines.append("# Review the plan and test in your own tenant before running.")
    lines.append("# This tool only generates commands.")
    lines.append("")
    lines.append("set -euo pipefail")
    lines.append("")

    for row in rows:
        email = row['email']
        lines.append(f"# === {row['action'].upper()}: {email} ===")
        if row['action'] == 'leave':
            cmds = generate_leaver_commands(row, departed_ou)
            for cmd in cmds:
                lines.append(cmd)
            lines.append("# NOTE: verify vacation/delegate behaviour on suspended users in your tenant")
        else:
            cmds = generate_joiner_commands(row)
            for cmd in cmds:
                lines.append(cmd)
        lines.append("")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description='Generate GAM offboard/onboard command plan from CSV')
    parser.add_argument('csv_file', help='Path to people CSV')
    parser.add_argument('--departed-ou', default='/Departed', help='OU for departed users (default: /Departed)')
    parser.add_argument('--out', help='Output file (default: stdout)')
    args = parser.parse_args()

    rows, errors = read_and_validate(args.csv_file)

    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        sys.exit(2)

    plan = generate_plan(rows, args.departed_ou)

    if args.out:
        with open(args.out, 'w') as f:
            f.write(plan)
    else:
        print(plan)


if __name__ == '__main__':
    main()