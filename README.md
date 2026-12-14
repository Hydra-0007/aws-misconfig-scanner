# AWS Misconfiguration Scanner

A dashboard that runs on your laptop and finds security misconfigurations in your AWS account.

1. Open the dashboard and paste read-only AWS access keys.
2. Check that the keys belong to the right account, then start the scan.
3. Get a list of every misconfiguration with fix steps, and download a **Word (.docx) report**.

The checks come from [Prowler](https://github.com/prowler-cloud/prowler) 5.55.0, an open-source cloud security tool: 687 AWS checks across 93 services, mapped to CIS, PCI DSS, ISO 27001, the AWS Foundational Security Best Practices and other frameworks. This project adds the dashboard, the key handling, scan history and the Word report.

![Overview page](docs/screenshots/overview.png)

## How it works

```
Browser --> Dashboard (FastAPI, only on 127.0.0.1) --> Scan process (Prowler) --> AWS read-only API calls
                    |                                         |
                    +------> SQLite file on your laptop <------+
                             (results only, never the keys)
```

- Each scan runs in its own process. The keys reach it through a private pipe and disappear when it ends.
- Results are saved, so you can compare scans and see what is new or fixed.
- Reports are created when you download them. Nothing is uploaded anywhere.

## Requirements

- Python 3.10, 3.11, 3.12 or 3.13 (Prowler doesn't support 3.14 yet)
- Windows, macOS or Linux
- About 2.5 GB of free disk space (Prowler installs SDKs for many clouds)
- Internet access to reach AWS

**Windows:** some file paths inside Prowler are longer than the old 260-character Windows limit, so the install fails unless long paths are turned on. `start-windows.bat` checks this and offers to turn them on for you. To do it by hand, run this once in PowerShell as administrator, then open a new terminal:

```powershell
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" -Name "LongPathsEnabled" -Value 1 -PropertyType DWORD -Force
```

Alternatively, run everything inside WSL (Ubuntu), which doesn't have this limit.

## Install

### Windows: one click

Clone the repository (or download it as a ZIP and unzip it), then double-click **`start-windows.bat`**. The first time, it:

1. Checks that Windows long file paths are on, and offers to turn them on. This needs administrator rights.
2. Finds Python 3.10 to 3.13. If none is installed, it tells you where to get it.
3. Creates the `.venv` folder and installs everything. This takes a few minutes.
4. Starts the dashboard and opens your browser.

After that, double-click it again whenever you want to use the scanner. It starts in seconds and only reinstalls when `pyproject.toml` changes, for example after an update. Keep the black window open while you use the scanner. Closing it stops the dashboard. If you double-click while the dashboard is already running, the browser simply opens it again.

Tip: right-click `start-windows.bat` and choose **Send to > Desktop (create shortcut)** to start the scanner from your desktop. On Windows 11, click **Show more options** first. For demo mode, open a terminal in the project folder and run `start-windows.bat demo`.

### macOS, Linux, or by hand

```bash
git clone https://github.com/Hydra-0007/aws-misconfig-scanner.git
cd aws-misconfig-scanner
python3 -m venv .venv            # Windows: py -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .
```

The install downloads Prowler and its dependencies, which takes a few minutes the first time. You only do this once. After that, start the scanner with:

```bash
cd aws-misconfig-scanner
source .venv/bin/activate        # Windows: .venv\Scripts\activate
awsscan
```

Or skip the activation and run `.venv/bin/awsscan` (Windows: `.venv\Scripts\awsscan`). Run `pip install -e .` again only if an update changes `pyproject.toml`.

## Try it first without AWS (demo mode)

```bash
awsscan demo
```

Your browser opens <http://127.0.0.1:8001>. The form is already filled with the example keys from the AWS documentation. Scans run against a simulated account with deliberately broken settings, such as a public S3 bucket, SSH open to the internet and a public EBS snapshot. A demo scan takes less than a minute. Nothing touches real AWS, and demo results are stored apart from real ones.

## Create read-only keys for your account

Use a dedicated IAM user that can only read. Don't use root user keys. The dashboard warns you if you do.

**In the AWS console:**

1. Open **IAM > Users > Create user**. Name it `security-scanner` and don't give it console access.
2. Choose **Attach policies directly** and select `SecurityAudit` and `ViewOnlyAccess`.
3. Optional, for full coverage: open **IAM > Policies > Create policy**, paste the JSON from [`iam/scanner-extra-permissions.json`](iam/scanner-extra-permissions.json), save it as `ScannerExtraReadOnly`, and attach it to the user.
4. Open the user, go to **Security credentials > Create access key**, and choose **Command Line Interface (CLI)**.

**Or with the AWS CLI:**

```bash
aws iam create-user --user-name security-scanner
aws iam attach-user-policy --user-name security-scanner --policy-arn arn:aws:iam::aws:policy/SecurityAudit
aws iam attach-user-policy --user-name security-scanner --policy-arn arn:aws:iam::aws:policy/job-function/ViewOnlyAccess
# Optional, for full coverage. It must be a managed policy: it's too large for an inline policy.
aws iam create-policy --policy-name ScannerExtraReadOnly --policy-document file://iam/scanner-extra-permissions.json
aws iam attach-user-policy --user-name security-scanner --policy-arn arn:aws:iam::<ACCOUNT_ID>:policy/ScannerExtraReadOnly
aws iam create-access-key --user-name security-scanner
```

If you sign in through IAM Identity Center (SSO), you can use short-term keys from the AWS access portal instead. Open the account, click **Access keys** next to your role, and choose **Option 3: Use individual values**. Paste all three values into the dashboard: the access key ID (it starts with `ASIA`), the secret access key and the session token. These keys expire when the role's session ends (1 hour by default, up to 12 hours). If they expire during a scan, the scan stops, keeps what it found so far and tells you. For a big account, copy fresh keys right before you start, or ask your AWS admin for a longer session duration. The scanner doesn't use profiles from `aws sso login`.

## Run a scan

```bash
awsscan
```

Your browser opens <http://127.0.0.1:8000>.

1. Click **New scan**. Paste the access key ID and secret access key, plus the session token if your keys start with `ASIA`. Choose all regions (recommended) or only some.
2. Click **Check keys**. The dashboard asks AWS who the keys belong to and shows the account ID and user. Nothing is scanned yet.
3. If it's the right account, click **Start scan**. A full scan can take from a few minutes to over an hour, depending on how many resources the account has. You can watch the progress and keep using the dashboard.
4. When it finishes, open the results, or download the Word report, CSV or JSON.
5. Deactivate or delete the access key in IAM when you're done.

| Step 1: enter keys | Step 2: confirm the account |
|---|---|
| ![New scan form](docs/screenshots/new-scan.png) | ![Confirm account page](docs/screenshots/confirm.png) |

| Live progress | One check with fix steps |
|---|---|
| ![Scan progress](docs/screenshots/progress.png) | ![Check detail page](docs/screenshots/check-detail.png) |

## What the dashboard shows

- **Overview**: failed findings by severity, pass rate, the checks to fix first, failures per service, a trend across scans, and what changed since the previous scan.
- **Failed checks**: every failed check, most severe first, with filters for severity and service.
- **Check page**: summary, impact and remediation (console steps, AWS CLI command, Terraform and CloudFormation examples), links, compliance frameworks, and the affected resources.
- **All results**: every result (failed, passed, manual review, muted) with filters and search.
- **Evidence**: under each result on the check page and in All results, what the scanner saw and how to check it yourself. See [Evidence](#evidence).
- **Scan history**: past scans, each with its report. Scans can be deleted.
- **Scan messages**: requests that AWS refused because of missing permissions. A "pass" for those checks may not cover every resource.

### Problem headings

Prowler's own check titles describe the safe setting, for example "EBS snapshot is not public". When a check fails, the dashboard, the Word report and the exports show a heading that names the problem instead, for example **"EBS Snapshot Is Publicly Shared"**. The dashboard's check page still shows Prowler's title next to it (as "Prowler check"), the CSV and JSON exports keep it in their own column, and passed results keep Prowler's title.

The headings for all 687 checks are in [`awsscan/data/issue_titles.csv`](awsscan/data/issue_titles.csv), one row per check:

| Column | Meaning |
|---|---|
| `check_id` | Prowler check ID |
| `severity`, `service` | From Prowler, to help sorting and review |
| `prowler_title` | Prowler's title (the safe setting) |
| `issue_title` | The heading shown when the check fails |

To change a heading, edit `issue_title` (for example in Excel, saved as CSV UTF-8) and restart the dashboard. Old scans and their reports pick up the change too, because headings are looked up when a page or report is built. Run `pytest` afterwards: the tests check that every check has exactly one heading, that headings are in Title Case, under 100 characters, unique, and keep the ports, days and versions from Prowler's title.

### Evidence

![Evidence for a public S3 bucket](docs/screenshots/evidence.png)

Each result on the check page and in **All results** has an **Evidence** section that you can open:

- **What the scanner saw**: the values that decided the result, for example `http_tokens: "optional"` when an EC2 instance doesn't require IMDSv2. The scanner finds them by reading the check's code in the installed Prowler, so it shows the fields the check uses, not the whole resource.
- **Expected**: the safe setting the check looks for.
- **Check it yourself**: read-only AWS CLI commands (`describe`, `get` or `list`) with the real resource ID and region filled in. Run them with the same read-only keys.
- **Full configuration**: the resource as Prowler read it during the scan, with secrets masked (see [Security](#security)).

Some results are about something missing, for example "no CloudTrail trail found". They have no resource configuration, so the details text and the command show what was looked for. For checks where reading the code doesn't find the right fields, [`awsscan/data/evidence.csv`](awsscan/data/evidence.csv) lists them (`field` rows) or gives the commands to show (`verify` rows). The tests check that every command is read-only and matches a real AWS API call.

Evidence is only on the dashboard: the Word report and the CSV and JSON exports don't include it. Scans made with older versions of the scanner have no evidence; scan again to see it.

## The Word report

![Report summary page](docs/screenshots/report.png)

- Cover page with the account, scope, scan times and overall risk
- Summary: failed findings by severity, the checks to fix first, failures per service, and how to read the report
- One section per failed check, headed with the problem found (for example "2.1 [CRITICAL] EBS Snapshot Is Publicly Shared"): **Summary**, **Impact**, **Remediation**, then (optionally) the AWS console steps and the AWS CLI command, links and the affected resources (the first 50 per check; the CSV export has all of them)
- Appendices: checks that need manual review, permission errors during the scan, and how the scan was done

When you click **Download Word report**, the dashboard first asks whether to include the hands-on fix steps (the AWS console walkthrough and the AWS CLI command). Choose **No** for a shorter report with just the summary, impact and remediation text; the step-by-step instructions are left out.

### Report for your client

The same page has a **Download for client** button. It makes a version of the report to send to the owner of the account, for example when you scan a client's account:

- Cover page with the client name, who prepared the report, a reference, the assessment date and the overall risk. You type these on the download page, and all of them are optional.
- Executive summary in plain language: overall risk, problems by severity, the five most important problems and what to fix first
- Scope and approach, with the limits of an automated, read-only review
- Remediation plan: critical problems within 7 days, high within 30 days, medium and low within 90 days
- Findings at a glance: every problem with an ID (F-01, F-02, ...), its severity, affected resources and fix-by time
- Detailed findings under the same IDs, then what each severity means, the checks that need manual review, and a short disclaimer

It leaves out what only matters to you: Prowler check IDs, the IAM user that ran the scan, permission errors, and notes that point to the dashboard or its CSV export. The fix-steps question applies to both versions. To change the fix-by times, edit `FIX_WITHIN` in `awsscan/report.py`.

### No mention of Prowler

Neither version of the Word report names Prowler or links to its website:

- **More information** keeps the AWS documentation links and leaves out hub.prowler.com and docs.prowler.com.
- The **Compliance** row leaves out Prowler's own score (ProwlerThreatScore).
- The few check texts that mention Prowler say "the scanner" instead, for example "Re-run the scan to confirm the check passes".
- The cover and the last appendix name aws-misconfig-scanner without the Prowler version.

Resource names and IDs stay exactly as AWS returned them, even if one contains the word, for example a role called `ProwlerScanRole`. The dashboard and the CSV and JSON exports are unchanged.

## Security

- **Keys stay in memory.** They are never written to the database, logs, reports or exports. After **Check keys**, they wait in memory for up to 10 minutes (one use only), then move to the scan process, which exits when the scan ends.
- **Read-only.** The scanner only makes read API calls, and the recommended policies can't change anything.
- **Only your computer can open the dashboard.** It listens on 127.0.0.1 and rejects other host names, which blocks DNS-rebinding attacks from malicious websites. Every form needs a CSRF token, and form posts sent from other websites are refused. A strict Content-Security-Policy blocks inline and third-party scripts, and pages are not cached.
- **Local AWS settings are ignored.** Profiles in `~/.aws` and `AWS_*` credential variables are not used, so the scan only uses the keys you typed.
- **Root keys need an extra confirmation.**
- **Data stays on your computer**, in a folder outside the project (so it can't be committed by accident):
  - Linux and macOS: `~/.local/share/aws-misconfig-scanner/`
  - Windows: `%LOCALAPPDATA%\aws-misconfig-scanner\`
  - Change it with `--data-dir` or the `AWSSCAN_DATA_DIR` variable. Delete scans in the dashboard, or delete the folder.
- **Safe exports.** AWS names and tags are HTML-escaped in the dashboard. CSV cells that start with `=`, `+`, `-` or `@` get a leading `'` so spreadsheet apps don't run them as formulas.
- **Evidence is masked before it's saved.** Prowler already replaces the secret fields it knows about, such as EC2 user data and Lambda environment variables, with `REDACTED`. In the scan process, before anything reaches the database, the scanner also masks fields named like passwords, tokens or private keys, passwords in URLs, `password=...` text and private key blocks. It saves at most 32,000 characters per resource, in the same local database as the results.
- A few permissions in `iam/scanner-extra-permissions.json` let Prowler read data to look for leaked secrets: Lambda code (`lambda:GetFunction*`), CloudWatch log events (`logs:FilterLogEvents`) and container image layers (`ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer`). Remove those lines if you don't want that. The related checks will then show permission errors.

Only scan AWS accounts you own or are allowed to audit.

## Commands

```text
awsscan [dashboard] [--port 8000] [--no-browser] [--data-dir PATH]
awsscan demo        [--port 8001] [--no-browser] [--data-dir PATH]
python -m awsscan   (same as awsscan)
```

Press Ctrl+C to stop the dashboard. A scan that is still running is stopped and marked as interrupted.

## Limitations

- Commercial AWS regions only (not GovCloud or China).
- One AWS account per scan.
- Demo mode covers 9 services in 2 regions, because the simulated AWS doesn't support every API. Its resources get new IDs on every scan, so they show up as both new and fixed between demo scans.
- A passed check means no problem was found in what the scanner could read. It doesn't prove the account is secure.

## Development

```bash
pip install -e ".[dev]"
pytest
```

The tests take about 20 seconds. One of them runs a real Prowler scan in a separate process against the simulated account and checks the results, the evidence, the Word report, and that neither the secret key nor the demo account's passwords are anywhere in the stored data.

```text
start-windows.bat one-click setup and start for Windows
awsscan/
  cli.py          command line
  settings.py     data folder, isolation from local AWS settings
  credentials.py  key checks with STS, short-lived in-memory key store
  scanner.py      runs Prowler in a separate process and saves results
  db.py           SQLite storage
  report.py       Word report (your version and the client version)
  exports.py      CSV and JSON exports
  textfmt.py      safe rendering of Prowler's Markdown texts
  issue_titles.py problem headings for failed checks (Title Case rules, lookup, search)
  data/issue_titles.csv  the 687 problem headings
  evidence.py     evidence on the dashboard (masking, fields, read-only verify commands)
  data/evidence.csv      evidence fields and commands for checks that need them
  demo.py         simulated AWS account for demo mode
  web/            FastAPI app, HTML templates, CSS and JavaScript
iam/              optional extra read-only IAM policy
tests/
```

Prowler is pinned to an exact version because the scanner uses its Python API. To upgrade, change the version in `pyproject.toml`, reinstall, and run the tests. If the new Prowler version adds, removes or renames checks, `tests/test_issue_titles.py` lists exactly which rows of `awsscan/data/issue_titles.csv` to add, remove or review. Until a new check gets a heading, it is shown as "Failed: <Prowler title>".

## Credits

The checks, their descriptions and fix guidance come from [Prowler](https://github.com/prowler-cloud/prowler) (Apache License 2.0). `iam/scanner-extra-permissions.json` is based on Prowler's `permissions/prowler-additions-policy.json`, without its one write permission (`securityhub:BatchImportFindings`), which this scanner doesn't need.
