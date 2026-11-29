#!/usr/bin/env python3
"""
asset_reconcile.py — Compare Intune device export with IT asset register.

Usage:
    python3 asset_reconcile.py intune_export.csv asset_register.csv \
        [--stale-days 30] [--warranty-days 60] [--today YYYY-MM-DD] [--csv findings.csv]

Exit codes:
    0 — no high-severity findings
    1 — high-severity findings present
    2 — bad input (missing file or missing required column)

Column mapping for Intune export (Devices > All devices). Microsoft changes these
occasionally — edit INTUNE_COL_MAP if your export differs.
"""
import csv
import argparse
import sys
from datetime import datetime, timedelta
from typing import List, Tuple, Dict, Optional, Any

# ---- Intune column mapping (edit here if Microsoft changes export columns) ----
INTUNE_COL_MAP = {
    'device_name': 'Device name',
    'serial': 'Serial number',
    'primary_user_upn': 'Primary user UPN',
    'last_checkin': 'Last check-in',
    'compliance': 'Compliance',
    'encrypted': 'Encrypted',
    'os': 'OS',
    'os_version': 'OS version',
    'ownership': 'Ownership',
}

REQUIRED_INTUNE_COLS = list(INTUNE_COL_MAP.values())
REQUIRED_REGISTER_COLS = ['asset_tag', 'serial', 'assigned_user', 'model',
                          'purchase_date', 'warranty_end', 'status']

# Severity order for sorting
SEVERITY_ORDER = {'high': 0, 'medium': 1, 'low': 2, 'info': 3}


def normalise_serial(serial: str) -> str:
    """Normalise serial: strip, uppercase, remove spaces."""
    if not serial:
        return ''
    return serial.strip().upper().replace(' ', '')


def parse_date(date_str: str) -> Optional[datetime]:
    """Parse date accepting multiple formats."""
    if not date_str or not date_str.strip():
        return None
    s = date_str.strip()
    # ISO with Z: 2026-11-28T10:30:00Z
    for fmt in ('%Y-%m-%dT%H:%M:%SZ', '%Y-%m-%d %H:%M:%S', '%m/%d/%Y %I:%M:%S %p'):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    return None


def parse_encrypted(val: str) -> bool:
    """Parse encrypted field: True/False/Yes/No case-insensitive."""
    if not val:
        return False
    v = val.strip().lower()
    return v in ('true', 'yes')


def parse_warranty_date(date_str: str) -> Optional[datetime]:
    """Parse warranty date (YYYY-MM-DD)."""
    if not date_str or not date_str.strip():
        return None
    try:
        return datetime.strptime(date_str.strip(), '%Y-%m-%d')
    except ValueError:
        return None


def read_intune_csv(path: str) -> Tuple[List[Dict], Optional[str]]:
    """Read Intune CSV, return (rows, error_message)."""
    try:
        with open(path, 'r', newline='', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            if not reader.fieldnames:
                return [], 'Intune CSV is empty'
            missing = [c for c in REQUIRED_INTUNE_COLS if c not in reader.fieldnames]
            if missing:
                return [], f'Intune CSV missing required column(s): {", ".join(missing)}'
            rows = list(reader)
            return rows, None
    except FileNotFoundError:
        return [], f'Intune file not found: {path}'
    except Exception as e:
        return [], f'Error reading Intune CSV: {e}'


def read_register_csv(path: str) -> Tuple[List[Dict], Optional[str]]:
    """Read asset register CSV, return (rows, error_message)."""
    try:
        with open(path, 'r', newline='', encoding='utf-8-sig') as f:
            reader = csv.DictReader(f)
            if not reader.fieldnames:
                return [], 'Asset register CSV is empty'
            missing = [c for c in REQUIRED_REGISTER_COLS if c not in reader.fieldnames]
            if missing:
                return [], f'Asset register CSV missing required column(s): {", ".join(missing)}'
            rows = list(reader)
            return rows, None
    except FileNotFoundError:
        return [], f'Asset register file not found: {path}'
    except Exception as e:
        return [], f'Error reading asset register CSV: {e}'


def reconcile(intune_rows: List[Dict], register_rows: List[Dict],
              args: argparse.Namespace) -> List[Tuple]:
    """
    Reconcile Intune and register data.
    Returns list of findings: (severity, serial, device, finding, detail, suggested_fix)
    """
    findings = []
    today = args.today
    stale_cutoff = today - timedelta(days=args.stale_days)
    warranty_cutoff = today + timedelta(days=args.warranty_days)

    # Build register lookup by normalised serial
    register_by_serial = {}
    register_serials_seen = set()
    duplicate_register_serials = set()
    for row in register_rows:
        serial = normalise_serial(row['serial'])
        if not serial:
            findings.append(('high', '', row.get('asset_tag', ''),
                             'Blank serial in register',
                             f"Asset tag {row.get('asset_tag', 'unknown')} has no serial number",
                             'Enter serial number in asset register'))
            continue
        if serial in register_serials_seen:
            duplicate_register_serials.add(serial)
        register_serials_seen.add(serial)
        if serial not in register_by_serial:
            register_by_serial[serial] = []
        register_by_serial[serial].append(row)

    # Report duplicate serials in register
    for serial in duplicate_register_serials:
        rows = register_by_serial[serial]
        tags = ', '.join(r['asset_tag'] for r in rows)
        findings.append(('high', serial, tags,
                         'Duplicate serial in register',
                         f'Serial {serial} appears on multiple assets: {tags}',
                         'Investigate and correct duplicate serial entries'))

    # Build Intune lookup by normalised serial
    intune_by_serial = {}
    intune_serials_seen = set()
    duplicate_intune_serials = set()
    for row in intune_rows:
        serial = normalise_serial(row[INTUNE_COL_MAP['serial']])
        device_name = row[INTUNE_COL_MAP['device_name']]
        if not serial:
            findings.append(('high', '', device_name,
                             'Blank serial in Intune',
                             f'Device "{device_name}" has no serial number in Intune',
                             'Check device enrollment / hardware inventory'))
            continue
        if serial in intune_serials_seen:
            duplicate_intune_serials.add(serial)
        intune_serials_seen.add(serial)
        if serial not in intune_by_serial:
            intune_by_serial[serial] = []
        intune_by_serial[serial].append(row)

    # Report duplicate serials in Intune
    for serial in duplicate_intune_serials:
        rows = intune_by_serial[serial]
        names = ', '.join(r[INTUNE_COL_MAP['device_name']] for r in rows)
        findings.append(('high', serial, names,
                         'Duplicate serial in Intune',
                         f'Serial {serial} appears on multiple devices: {names}',
                         'Investigate duplicate device records in Intune'))

    # ---- Check Intune devices against register ----
    for serial, intune_devices in intune_by_serial.items():
        if serial in duplicate_intune_serials:
            continue  # already reported
        register_entries = register_by_serial.get(serial, [])
        primary_intune = intune_devices[0]  # first one for reporting
        device_name = primary_intune[INTUNE_COL_MAP['device_name']]
        upn = primary_intune[INTUNE_COL_MAP['primary_user_upn']]
        last_checkin_str = primary_intune[INTUNE_COL_MAP['last_checkin']]
        compliance = primary_intune[INTUNE_COL_MAP['compliance']]
        encrypted = primary_intune[INTUNE_COL_MAP['encrypted']]
        ownership = primary_intune[INTUNE_COL_MAP['ownership']]

        # High: device in Intune but not in register
        if not register_entries:
            findings.append(('high', serial, device_name,
                             'Device in Intune but not in register',
                             f'Intune device "{device_name}" (serial {serial}) has no matching asset register entry',
                             'Add device to asset register or retire in Intune'))
            continue

        # Use first matching register entry for detailed checks
        reg = register_entries[0]
        asset_tag = reg['asset_tag']
        reg_user = reg['assigned_user']
        reg_status = reg['status'].lower()
        warranty_end = parse_warranty_date(reg['warranty_end'])

        # High: not encrypted
        if not parse_encrypted(encrypted):
            findings.append(('high', serial, device_name,
                             'Device not encrypted',
                             f'Intune reports encryption: {encrypted}',
                             'Enable BitLocker / FileVault and verify in Intune'))

        # High: non-compliant
        if compliance.strip().lower() != 'compliant':
            findings.append(('high', serial, device_name,
                             'Device non-compliant',
                             f'Intune compliance status: {compliance}',
                             'Remediate compliance policy violations'))

        # Medium: stale check-in
        last_checkin = parse_date(last_checkin_str)
        if last_checkin and last_checkin < stale_cutoff:
            days_stale = (today - last_checkin).days
            findings.append(('medium', serial, device_name,
                             'Stale Intune check-in',
                             f'Last check-in {last_checkin.strftime("%Y-%m-%d")} ({days_stale} days ago, threshold {args.stale_days} days)',
                             'Investigate device connectivity / user status'))

        # Medium: user mismatch (case-insensitive)
        if upn.strip().lower() != reg_user.strip().lower():
            findings.append(('medium', serial, device_name,
                             'Assigned user mismatch',
                             f'Intune UPN: {upn}; register: {reg_user}',
                             'Update asset register or Intune primary user'))

        # Warranty checks
        if warranty_end and reg_status != 'retired':  # retired kit needs no warranty
            if warranty_end < today:
                findings.append(('medium', serial, device_name,
                                 'Warranty expired',
                                 f'Warranty ended {warranty_end.strftime("%Y-%m-%d")} ({(today - warranty_end).days} days ago)',
                                 'Plan replacement or extend warranty'))
            elif warranty_end <= warranty_cutoff:
                days_left = (warranty_end - today).days
                findings.append(('low', serial, device_name,
                                 'Warranty expiring soon',
                                 f'Warranty ends {warranty_end.strftime("%Y-%m-%d")} (in {days_left} days)',
                                 'Schedule replacement or warranty extension'))

        # High: retired but still checking in
        if reg_status == 'retired' and last_checkin and last_checkin >= stale_cutoff:
            findings.append(('high', serial, device_name,
                             'Retired device still checking in to Intune',
                             f'Asset register shows retired but last check-in was {last_checkin.strftime("%Y-%m-%d")}',
                             'Wipe and retire device in Intune immediately'))

    # ---- Check register assets not in Intune ----
    for serial, reg_entries in register_by_serial.items():
        if serial in duplicate_register_serials:
            continue
        if serial not in intune_by_serial:
            reg = reg_entries[0]
            status = reg['status'].lower()
            # Medium: active asset not in Intune
            if status == 'active':
                findings.append(('medium', serial, reg['asset_tag'],
                                 'Active asset not seen in Intune',
                                 f'Asset tag {reg["asset_tag"]} (serial {serial}) is active but not in Intune',
                                 'Enroll device in Intune or update asset status'))
            # Spare/retired missing from Intune: NOT a finding (per spec)

    # Sort findings: severity order, then device name
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f[0], 99), f[2].lower()))
    return findings


def print_markdown(findings: List[Tuple]) -> None:
    """Print findings as Markdown to stdout."""
    # Count by severity
    counts = {'high': 0, 'medium': 0, 'low': 0, 'info': 0}
    for f in findings:
        sev = f[0]
        if sev in counts:
            counts[sev] += 1

    print(f"## Asset Reconciliation Summary")
    print(f"")
    print(f"- **High**: {counts['high']}")
    print(f"- **Medium**: {counts['medium']}")
    print(f"- **Low**: {counts['low']}")
    print(f"- **Info**: {counts['info']}")
    print(f"")

    if not findings:
        print("No findings.")
        return

    print(f"| Severity | Serial | Device | Finding | Detail | Suggested Fix |")
    print(f"|----------|--------|--------|---------|--------|---------------|")
    for sev, serial, device, finding, detail, fix in findings:
        # Escape pipes for markdown table
        device = device.replace('|', '\\|')
        finding = finding.replace('|', '\\|')
        detail = detail.replace('|', '\\|')
        fix = fix.replace('|', '\\|')
        serial = serial.replace('|', '\\|')
        print(f"| {sev.capitalize()} | {serial} | {device} | {finding} | {detail} | {fix} |")


def write_csv(findings: List[Tuple], path: str) -> None:
    """Write findings to CSV."""
    with open(path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['severity', 'serial', 'device', 'finding', 'detail', 'suggested_fix'])
        for row in findings:
            writer.writerow(row)


def main():
    parser = argparse.ArgumentParser(
        description='Reconcile Intune device export with IT asset register.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument('intune_csv', help='Intune device export CSV')
    parser.add_argument('register_csv', help='Asset register CSV')
    parser.add_argument('--stale-days', type=int, default=30,
                        help='Days since last check-in to consider stale (default: 30)')
    parser.add_argument('--warranty-days', type=int, default=60,
                        help='Days before warranty expiry to warn (default: 60)')
    parser.add_argument('--today', type=str, default=None,
                        help='Reference date YYYY-MM-DD (default: today)')
    parser.add_argument('--csv', type=str, default=None,
                        help='Write findings to CSV file')

    args = parser.parse_args()

    # Parse --today
    if args.today:
        try:
            args.today = datetime.strptime(args.today, '%Y-%m-%d')
        except ValueError:
            print(f'Error: --today must be YYYY-MM-DD', file=sys.stderr)
            sys.exit(2)
    else:
        args.today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)

    # Read CSVs
    intune_rows, err = read_intune_csv(args.intune_csv)
    if err:
        print(f'Error: {err}', file=sys.stderr)
        sys.exit(2)

    register_rows, err = read_register_csv(args.register_csv)
    if err:
        print(f'Error: {err}', file=sys.stderr)
        sys.exit(2)

    # Reconcile
    findings = reconcile(intune_rows, register_rows, args)

    # Output
    print_markdown(findings)

    if args.csv:
        write_csv(findings, args.csv)

    # Exit code
    has_high = any(f[0] == 'high' for f in findings)
    sys.exit(1 if has_high else 0)


if __name__ == '__main__':
    main()