# network-tools

Network operations tooling for personal use: a daily security and news digest, and (coming next) CVE/KEV alerts.
Generic only: vendor and product names, public feeds and version numbers. No employer data.

## Folder layout

| Folder | What it is | Status |
|---|---|---|
| `digest/` | Daily Network Digest: Python checks + config read by a scheduled Claude task each morning | In use |
| `alerts/` | 4-hourly CVE/KEV alert check (Python on GitHub Actions, no AI), posting to Slack | New |

### digest/

| File | Purpose |
|---|---|
| `digest-config.yaml` | What to watch: delivery, rules, vendors -> products -> versions, topics, sources |
| `config_lib.py` | Loads and validates the config, builds name matchers |
| `kev_check.py` | CISA Known Exploited Vulnerabilities matches |
| `psirt_check.py` | New CVEs from every vendor (CVE Program `cvelistV5` delta log) |
| `versions.py` | Is a watched version affected? (ALERT / WARNING flags) |
| `cloud_check.py` | Azure "what's new" filter (weekly) |
| `eol_check.py` | New releases and end-of-life dates from endoflife.date (weekly) |
| `run-instructions.md` | Step-by-step instructions the scheduled run follows |

Runtime files (`state.json`, `latest-digest.html`) are **not** kept here: they change every run and live with the scheduled task.

### alerts/

| File | Purpose |
|---|---|
| `alert_check.py` | Matches new CISA KEV entries and newly published CVEs against `digest/digest-config.yaml`, posts only NEW hits to Slack |
| `../.github/workflows/alert-check.yml` | Runs it every 4 hours (and on demand: `normal`, `dry-run` or `test`) |

What gets alerted, one line per hit:

| Flag | Meaning |
|---|---|
| 🔴 | On CISA KEV **and** one of your watched versions is affected |
| 🟠 | On CISA KEV for a vendor/product you watch |
| 🟡 | Not on KEV, but one of your watched versions is affected with CVSS >= `rules.flag_min_cvss` |

Example: `🔴 CVE-2026-12345, HPE Aruba Networking AOS-CX, KEV, affects AOS-CX 10.16.1060, CVSS 9.8, fix by 2026-12-31, https://nvd.nist.gov/vuln/detail/CVE-2026-12345`

- The Slack incoming webhook is read only from the GitHub Secret `SLACK_WEBHOOK_URL`. It is never printed or committed.
- Seen-state (CVE ids and dates only) lives in the GitHub Actions cache, so nothing is committed back to the repo. If the cache is lost, at most the last few days of hits are posted again.
- Without `SLACK_WEBHOOK_URL` the script is a dry run: `python3 -I alerts/alert_check.py --dry-run`.
- The workflow has `contents: read` only, and actions are pinned to commit SHAs.

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
export DIGEST_TO="you@example.com"           # or create digest/digest-config.local.yaml (see below)
python3 -I digest/config_lib.py digest/digest-config.yaml          # validate config
python3 -I digest/kev_check.py digest/digest-config.yaml 7         # KEV matches, last 7 days
```

`digest/digest-config.local.yaml` (git-ignored):

```yaml
delivery:
  to: you@example.com
```

## No secrets policy

This repository is **public**.

- Never commit passwords, API keys, tokens, webhooks, SNMP communities, PSKs, RADIUS/TACACS secrets, email addresses or other personal details.
- Personal values come from environment variables or git-ignored `*.local.yaml` files; CI secrets go in **GitHub Secrets**.
- No employer data: configs, IP addresses, hostnames, topology or customer names. `config_lib.py` rejects IP addresses in the config.
- Run a secrets scan (e.g. `gitleaks detect`) before every push.
