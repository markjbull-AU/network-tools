# network-tools

Network operations tooling for personal use: a daily security and news digest, and (coming next) CVE/KEV alerts.
Generic only: vendor and product names, public feeds and version numbers. No employer data.

## Folder layout

| Folder | What it is | Status |
|---|---|---|
| `digest/` | Daily Network Digest: Python checks + config read by a scheduled Claude task each morning | In use |
| `alerts/` | Hourly CVE/KEV and provider-outage alert checks (Python on GitHub Actions, no AI), posting to Slack | In use |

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

Both checks run every hour at :23 past, from one workflow. Manual runs pick a `mode` (`normal`, `dry-run`, `test`) and a `check` (`both`, `kev-cve`, `outages`).

| File | Purpose | Slack channel / secret |
|---|---|---|
| `alert_check.py` | New CISA KEV entries and newly published CVEs matched against `digest/digest-config.yaml` | #alerts-security / `SLACK_WEBHOOK_URL` |
| `outage_check.py` | New incidents on the status feeds in `sources.outages.status_feeds` (AWS, Azure, Google Cloud, Microsoft 365, Cloudflare, Claude) | #alerts-outages / `SLACK_WEBHOOK_OUTAGES` |
| `slack_post.py` | Posts to a webhook read from an environment variable; never prints the URL | |
| `test_outage_check.py` | Offline test with made-up feeds: `python3 -I alerts/test_outage_check.py` | |
| `../.github/workflows/alerts-hourly.yml` | The hourly workflow | |

KEV/CVE flags, one line per hit:

| Flag | Meaning |
|---|---|
| 🔴 | On CISA KEV **and** one of your watched versions is affected |
| 🟠 | On CISA KEV for a vendor/product you watch |
| 🟡 | Not on KEV, but one of your watched versions is affected with CVSS >= `rules.flag_min_cvss` |

Outage lines: 🌐 once when an incident starts, ✅ once when it is resolved. Only incidents that are in an Australian region, multi-region/global, on an `in_use` product (e.g. Claude), or on the Azure / Microsoft 365 public status pages (which only list widespread issues). Scheduled maintenance is skipped.

Example: `🌐 AWS ap-southeast-2: Increased API Error Rates (started Thu 17:00 Brisbane; AU region)`

- Webhooks are read only from GitHub Secrets. They are never printed or committed.
- Seen-state (public CVE ids, incident keys and times only) lives in the GitHub Actions cache, so nothing is committed back. If the cache is lost, a few recent alerts may be posted again (open incidents from the last 24 hours, KEV hits from the last 3 days).
- Without a webhook secret a script is a dry run, e.g. `python3 -I alerts/outage_check.py --dry-run`.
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
