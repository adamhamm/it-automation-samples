# asset_reconcile

Compare a Microsoft Intune device export CSV with an IT asset register CSV and report gaps.

## Purpose

Small offices often maintain an asset spreadsheet that drifts from what Intune actually sees. This tool reconciles the two sources and surfaces:

- Devices in Intune but not registered (unmanaged assets)
- Unencrypted or non-compliant devices
- Stale Intune check-ins (device may be lost/offline)
- User assignment mismatches
- Expiring or expired warranties
- Retired assets still checking in (access risk)
- Duplicate or blank serial numbers

## Input Formats

### Intune Export (Devices → All devices → Export)

Expected columns (case-sensitive, match Microsoft's export as of writing):

| Column | Description |
|--------|-------------|
| Device name | Device display name |
| Serial number | Hardware serial |
| Primary user UPN | User principal name |
| Last check-in | Last Intune check-in timestamp |
| Compliance | Compliance status (e.g. `Compliant`, `NonCompliant`) |
| Encrypted | Encryption status (`True`/`False`/`Yes`/`No`) |
| OS | Operating system |
| OS version | OS version |
| Ownership | `Corporate` or `Personal` |

**Date formats accepted for `Last check-in`:**
- `YYYY-MM-DD HH:MM:SS` (e.g. `2026-11-27 09:15:00`)
- ISO `YYYY-MM-DDTHH:MM:SSZ` (e.g. `2026-11-28T07:45:00Z`)
- US `M/D/YYYY h:mm:ss AM/PM` (e.g. `11/20/2026 02:30:00 PM`)

> **Note:** Intune column names match the Devices > All devices export as of writing; check them against your own export (Microsoft changes them occasionally). Column mapping lives in one dict at the top of the script (`INTUNE_COL_MAP`).

### Asset Register

Expected columns (lowercase, no spaces):

| Column | Description |
|--------|-------------|
| asset_tag | Internal asset tag |
| serial | Hardware serial (matched to Intune) |
| assigned_user | User email/UPN |
| model | Hardware model |
| purchase_date | `YYYY-MM-DD` |
| warranty_end | `YYYY-MM-DD` |
| status | `active`, `spare`, or `retired` |

Serial numbers are normalised for matching: stripped, uppercased, spaces removed.

## Usage

```bash
python3 asset_reconcile.py intune_export.csv asset_register.csv \
    [--stale-days 30] [--warranty-days 60] [--today YYYY-MM-DD] [--csv findings.csv]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--stale-days` | 30 | Days since last check-in to flag as stale |
| `--warranty-days` | 60 | Days before warranty expiry to warn (low); expired = medium |
| `--today` | today | Reference date for deterministic runs (YYYY-MM-DD) |
| `--csv` | – | Also write findings to CSV |

**Exit codes:**
- `0` — no high-severity findings
- `1` — high-severity findings present
- `2` — bad input (missing file or missing required column)

## Findings

| Severity | Finding | Trigger |
|----------|---------|---------|
| **High** | Device in Intune but not in register | Serial in Intune, absent from register |
| **High** | Device not encrypted | Intune `Encrypted` = False/No |
| **High** | Device non-compliant | Intune `Compliance` ≠ `Compliant` |
| **High** | Retired device still checking in | Register `status=retired` but check-in within stale window |
| **High** | Duplicate serial in Intune | Same serial on multiple Intune devices |
| **High** | Duplicate serial in register | Same serial on multiple asset tags |
| **High** | Blank serial in Intune | Device missing serial |
| **High** | Blank serial in register | Asset missing serial |
| **Medium** | Active asset not seen in Intune | Register `status=active` but serial absent from Intune |
| **Medium** | Stale Intune check-in | Last check-in > `--stale-days` ago |
| **Medium** | Assigned user mismatch | Intune UPN ≠ register `assigned_user` (case-insensitive) |
| **Medium** | Warranty expired | `warranty_end` < `--today` |
| **Low** | Warranty expiring soon | `warranty_end` within `--warranty-days` |
| **Info** | (reserved) | — |

*Spare/retired assets missing from Intune are **not** findings.*

## Sample Output

Run on the included sample files with a fixed date for reproducibility:

```bash
python3 asset_reconcile.py sample_intune_export.csv sample_asset_register.csv --today 2026-11-28
```

```
## Asset Reconciliation Summary

- **High**: 7
- **Medium**: 4
- **Low**: 1
- **Info**: 0

| Severity | Serial | Device | Finding | Detail | Suggested Fix |
|----------|--------|--------|---------|--------|---------------|
| High |  | AT-BLANK | Blank serial in register | Asset tag AT-BLANK has no serial number | Enter serial number in asset register |
| High | DT001 | AT-DT001, AT-DT001-DUP | Duplicate serial in register | Serial DT001 appears on multiple assets: AT-DT001, AT-DT001-DUP | Investigate and correct duplicate serial entries |
| High | DT001 | EX-DENTAL-DT01, EX-DENTAL-DUP | Duplicate serial in Intune | Serial DT001 appears on multiple devices: EX-DENTAL-DT01, EX-DENTAL-DUP | Investigate duplicate device records in Intune |
| High | DT002 | EX-DENTAL-DT02 | Device non-compliant | Intune compliance status: NonCompliant | Remediate compliance policy violations |
| High | DT003 | EX-DENTAL-DT03 | Device not encrypted | Intune reports encryption: False | Enable BitLocker / FileVault and verify in Intune |
| High | DT006 | EX-DENTAL-DT06 | Retired device still checking in to Intune | Asset register shows retired but last check-in was 2026-11-20 | Wipe and retire device in Intune immediately |
| High | UNREG001 | EX-DENTAL-UNREG | Device in Intune but not in register | Intune device "EX-DENTAL-UNREG" (serial UNREG001) has no matching asset register entry | Add device to asset register or retire in Intune |
| Medium | DT002 | EX-DENTAL-DT02 | Assigned user mismatch | Intune UPN: office.mgr@example-dental.test; register: dr.jones@example-dental.test | Update asset register or Intune primary user |
| Medium | DT005 | EX-DENTAL-DT05 | Assigned user mismatch | Intune UPN: NEW-HIRE@example-dental.test; register: dr.nguyen@example-dental.test | Update asset register or Intune primary user |
| Medium | LT002 | EX-DENTAL-LT02 | Stale Intune check-in | Last check-in 2026-10-15 (43 days ago, threshold 30 days) | Investigate device connectivity / user status |
| Medium | LT002 | EX-DENTAL-LT02 | Warranty expired | Warranty ended 2026-11-01 (27 days ago) | Plan replacement or extend warranty |
| Low | LT004 | EX-DENTAL-LT04 | Warranty expiring soon | Warranty ends 2027-01-15 (in 48 days) | Schedule replacement or warranty extension |
```

## Requirements

- Python 3.8+
- Standard library only (no external dependencies)

## Testing

```bash
python3 -m unittest -v test_asset_reconcile
```

All 31 tests pass, covering every finding type, date parsing, serial normalisation, duplicate/blank handling, and CLI exit codes.