# offboard_plan.py

Generate a reviewable GAM command plan for Google Workspace leavers and joiners from a CSV file.

**This tool only generates commands — it never executes them.** Review the plan and test in your own tenant before running.

Command syntax follows the GAM7 (GAMADV-XTD3) documentation.

## CSV Format

Columns (required unless noted):

| Column | Description |
|--------|-------------|
| `action` | `leave` or `join` |
| `email` | User email address |
| `first_name` | Given name |
| `last_name` | Family name |
| `manager_email` | Manager's email (required for leavers) |
| `ou` | Org unit path (required for joiners) |
| `groups` | Semicolon-separated group emails |
| `license_sku` | GAM licence SKU name, e.g. `workspacebusinessstarter` (optional, joiners only; `gam print licenses` shows the SKUs already in your tenant) |
| `last_day` | YYYY-MM-DD (required for leavers) |

Example `sample_people.csv`:
```csv
action,email,first_name,last_name,manager_email,ou,groups,license_sku,last_day
leave,alice.chen@example-dental.test,Alice,Chen,bob.martinez@example-dental.test,/Clinical,clinicians;calendar-access,,2026-12-11
leave,david.park@example-dental.test,David,Park,bob.martinez@example-dental.test,/Admin,admins;billing,,2026-12-18
join,emma.wilson@example-dental.test,Emma,Wilson,,/Front Desk,reception;calendar-access,workspacebusinessstarter,
join,frank.okeefe@example-dental.test,Frank,O'Keefe,,/Clinical,clinicians;xray-access,workspacebusinessstarter,
```

## Usage

```bash
python3 offboard_plan.py people.csv [--departed-ou /Departed] [--out plan.sh]
```

- `--departed-ou` — OU for departed users (default: `/Departed`)
- `--out` — Write plan to file instead of stdout

Exit codes:
- `0` — success
- `2` — validation errors (all reported at once with row numbers)

## Validation

The tool refuses to generate a plan if any of these are found (reports ALL errors with row numbers):
- Unknown action (not `leave` or `join`)
- Invalid email format
- Leaver missing `manager_email`
- Leaver whose manager is also a leaver in the same file
- Duplicate email rows
- Joiner missing `ou`
- Leaver missing `last_day` or invalid date format

## Leaver Command Order

For each leaver, commands are generated in this exact order:

1. `gam update user EMAIL suspended on`
2. `gam update user EMAIL password random`
3. `gam user EMAIL signout`
4. `gam user EMAIL deprovision` (revokes app passwords, backup codes, OAuth tokens)
5. `gam user EMAIL delete groups`
6. `gam create datatransfer EMAIL gdrive MANAGER privacy_level shared,private`
7. `gam user EMAIL vacation on subject "No longer with the company" message "Please contact MANAGER."`
8. `gam user EMAIL add delegate MANAGER`
9. `gam update mobile query "email:EMAIL" action account_wipe` (removes company account from phones; review before running)
10. `gam update user EMAIL ou DEPARTED_OU`

> **NOTE:** verify vacation/delegate behaviour on suspended users in your tenant

## Joiner Commands

For each joiner:
1. `gam create user EMAIL firstname FIRST lastname LAST password random changepassword on org OU`
2. One `gam update group GROUP add member user EMAIL` per group
3. `gam user EMAIL add license LICENSE_SKU` (only if `license_sku` provided)

All substituted values are shell-quoted with `shlex.quote`.

## Sample Output

Running `python3 offboard_plan.py sample_people.csv` produces:

```
#!/usr/bin/env bash
# Generated: 2026-11-28T19:22:39
# Input file: sample_people.csv
#
# Command syntax follows the GAM7 documentation.
# Review the plan and test in your own tenant before running.
# This tool only generates commands.

set -euo pipefail

# === LEAVE: alice.chen@example-dental.test ===
gam update user alice.chen@example-dental.test suspended on
gam update user alice.chen@example-dental.test password random
gam user alice.chen@example-dental.test signout
gam user alice.chen@example-dental.test deprovision  # revokes app passwords, backup codes and OAuth tokens
gam user alice.chen@example-dental.test delete groups
gam create datatransfer alice.chen@example-dental.test gdrive bob.martinez@example-dental.test privacy_level shared,private
gam user alice.chen@example-dental.test vacation on subject "No longer with the company" message "Please contact bob.martinez@example-dental.test."
gam user alice.chen@example-dental.test add delegate bob.martinez@example-dental.test
gam update mobile query "email:alice.chen@example-dental.test" action account_wipe  # removes company account from phones; review before running
gam update user alice.chen@example-dental.test ou /Departed
# NOTE: verify vacation/delegate behaviour on suspended users in your tenant

# === LEAVE: david.park@example-dental.test ===
gam update user david.park@example-dental.test suspended on
gam update user david.park@example-dental.test password random
gam user david.park@example-dental.test signout
gam user david.park@example-dental.test deprovision  # revokes app passwords, backup codes and OAuth tokens
gam user david.park@example-dental.test delete groups
gam create datatransfer david.park@example-dental.test gdrive bob.martinez@example-dental.test privacy_level shared,private
gam user david.park@example-dental.test vacation on subject "No longer with the company" message "Please contact bob.martinez@example-dental.test."
gam user david.park@example-dental.test add delegate bob.martinez@example-dental.test
gam update mobile query "email:david.park@example-dental.test" action account_wipe  # removes company account from phones; review before running
gam update user david.park@example-dental.test ou /Departed
# NOTE: verify vacation/delegate behaviour on suspended users in your tenant

# === JOIN: emma.wilson@example-dental.test ===
gam create user emma.wilson@example-dental.test firstname Emma lastname Wilson password random changepassword on org '/Front Desk'
gam update group reception add member user emma.wilson@example-dental.test
gam update group calendar-access add member user emma.wilson@example-dental.test
gam user emma.wilson@example-dental.test add license workspacebusinessstarter

# === JOIN: frank.okeefe@example-dental.test ===
gam create user frank.okeefe@example-dental.test firstname Frank lastname 'O'"'"'Keefe' password random changepassword on org /Clinical
gam update group clinicians add member user frank.okeefe@example-dental.test
gam update group xray-access add member user frank.okeefe@example-dental.test
gam user frank.okeefe@example-dental.test add license workspacebusinessstarter
```

## Testing

```bash
python3 -m unittest -v test_offboard_plan
```

All 15 tests pass, covering:
- Validation errors (unknown action, invalid email, missing manager, manager also leaver, duplicate email, missing OU, all errors reported together)
- Leaver command order and suspend-first requirement
- Shell quoting of values with spaces/quotes (e.g., `O'Keefe`)
- Vacation/delegate note present
- Joiner group commands (one per group)
- License line only when `license_sku` set
- Output starts with `set -euo pipefail`
- No `subprocess` import in module

## Requirements

- Python 3.8+
- Standard library only (`csv`, `shlex`, `re`, `argparse`, `datetime`)
- No external dependencies
- Does not call `subprocess` or execute GAM

## License

MIT. See the LICENSE file in the repository root.