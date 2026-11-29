# IT automation samples

Small command-line tools for the admin work small offices put off: email that lands in spam, staff leaving, and an asset spreadsheet nobody trusts. Each one is a single Python file with no dependencies beyond the standard library, plus tests and sample data. Every example output in the READMEs was produced by running the tool on the included sample files.

| Tool | What it does |
|------|--------------|
| [dmarc_check](dmarc_check/) | Checks a domain's SPF, DKIM, DMARC and MX records and lists what to fix, worst first. |
| [offboard_plan](offboard_plan/) | Turns a CSV of leavers and joiners into an ordered Google Workspace (GAM) command plan you review before running. It never runs anything itself. |
| [asset_reconcile](asset_reconcile/) | Compares an Intune device export with your asset register: unregistered or unencrypted devices, stale check-ins, retired kit still online, warranties running out. |

All sample data is fictional (`example-dental.test`). The GAM command syntax and the Intune export column names follow the vendors' documentation, but I have not run these tools against a live client tenant, so check them against your own setup first.

## Running the tests

Python 3.10 or newer:

```bash
cd dmarc_check && python3 -m unittest -v test_dmarc_check
cd offboard_plan && python3 -m unittest -v test_offboard_plan
cd asset_reconcile && python3 -m unittest -v test_asset_reconcile
```

## About

Written by Adam Hamm, an endpoint and systems administrator in Chicago (Intune, SCCM, Jamf, Google Workspace, Linux). Available for small-business IT and automation work.

MIT licensed.
