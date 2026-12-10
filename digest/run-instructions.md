# Daily Network Digest - run instructions (v2, 9 Dec 2026; read by the 5:47 AM scheduled run)

Code + config (D): the digest/ folder of a fresh clone of the network-tools repo (main), e.g. /tmp/network-tools/digest.
Runtime files (S): /mnt/project-files/daily-digest/ - state.json, latest-digest.html and
  digest-config.local.yaml (delivery address, copied into D at the start of each run).
  These are NOT in the repo (public, and they change every run). Never commit or push from the run.
Config: D/digest-config.yaml (vendors -> products -> versions; delivery, rules, topics, sources)
  delivery.to is "env:DIGEST_TO": set DIGEST_TO, or copy S/digest-config.local.yaml next to the config.
State:  S/state.json (last_run, seen lists, eol baseline, watched_versions_hash). Create keys if missing.
Window: since state.last_run (or last 24 h). Show times in Brisbane time (AEST, UTC+10).
Weekly day: config delivery.weekly_day (Monday) - adds the WEEKLY block.

## 0. Validate the config (always first)
- python3 -I D/config_lib.py D/digest-config.yaml
- Exit code 2 = broken. Then send ONLY a short email: subject "Daily Network Digest - <date> - CONFIG ERROR",
  body = the error lines + "Fix the file or ask Claude to fix it; no digest was built today." Post one line in the thread too. Stop.
- If OK, continue. Compute hash = sha256(json.dumps([(w["name"], w["versions"]) for w in config_lib.load(cfg).watched()]))[:12]; if it differs from state.watched_versions_hash, do step 0a.

## 0a. New watched versions (one-off)
- python3 -I D/kev_check.py D/digest-config.yaml 0   (whole KEV catalogue, watched-version hits only)
- python3 -I D/psirt_check.py D/digest-config.yaml <30 days ago ISO>   (keep items with your_versions_affected)
- Add a table "Existing issues for your versions" at the top. Store the new hash.

## DAILY BLOCK (risk-focused)

### 1. CVEs on CISA KEV
- python3 -I D/kev_check.py D/digest-config.yaml <days since last_run, min 1>
- Each match has vendor, product, status (in_use/interest), cvss, flag, your_versions_affected.

### 2. Vendor advisories (CVE Program = every vendor PSIRT)
- python3 -I D/psirt_check.py D/digest-config.yaml <state.last_run>
- Rules applied by the script: in_use products CVSS >= 7, interest products CVSS >= 9, watched versions affected CVSS >= 7.
- Drop CVEs already in the KEV table. Dedupe with state.seen_psirt. For each, WebFetch the vendor link for the fixed version if quick.

### Flags and table layout (sections 1 and 2)
- Columns: Flag | CVE | Vendor / Product | Status | CVSS | Your version | What it is | Fix / link.
- Flag: "🔴 ALERT" (your version affected + on KEV), "🟠 WARNING" (your version affected, CVSS >= 7, not KEV), else blank.
- Order: ALERT, WARNING, in_use, then interest by CVSS (scripts already sort this way).
- Any ALERT: make it Top 3 item 1 and append " - 🔴 ALERT" to the subject.

### 3. Cloud provider security bulletins (networking/security services)
- Azure: python3 -I D/psirt_check.py D/digest-config.yaml <state.last_run> --all-severities Microsoft  (keep only Azure* products here - Copilot items belong in section 2; do NOT WebFetch the MSRC rss - too big, served stale).
- AWS: WebFetch sources.cloud_security_bulletins.aws; items after last_run naming an AWS product in config or an extra_services name.
- GCP: WebFetch sources.cloud_security_bulletins.gcp; bulletins with Published date after last_run whose affected products are Google Cloud products in config or extra_services.
- Dedupe with state.seen_bulletins. Per item: cloud, id/CVE, service, severity, what it is, "provider-patched" vs "customer action", link.

### 4. ASD's ACSC alerts and advisories
- Gmail search_threads with sources.acsc.gmail_query plus after:<last_run date YYYY/MM/DD>; get_thread each (PLAIN_TEXT): title, level, date, products, cyber.gov.au link.
- Report all; ones naming a config vendor/product or topic first, marked "Affects your products". Dedupe with state.seen_acsc_msgs.
- Fallback only if no ACSC email for 7+ days or Gmail fails: WebSearch (extended, allowed_domains ["cyber.gov.au"]); say so in footer.

### 4a. Australian cyber incidents (sources.au_incidents)
- WebFetch each news source and the OAIC media centre; keep items after last_run about a specific publicised cyber incident or data breach affecting an Australian organisation (or a government statement about one). Skip vendor press releases, opinion, surveys and overseas-only incidents.
- One row per incident, not per article: group stories about the same organisation and incident; cite the most authoritative source first (company/ASX statement or government > iTnews/Cyber Daily > others), link up to 2 sources.
- First run (state.seen_incidents empty): look back 7 days so current incidents are included once.
- Dedupe with state.seen_incidents = {org: last_update_date}. Already reported: show only if there is material new info (e.g. data now for sale, number of people affected, regulator action), marked "Update".
- Columns: Organisation | What happened (1 line, facts only, say "reported"/"alleged" where unconfirmed) | Date | Why it matters to a network engineer (e.g. exposed edge device, third-party/supplier access, credential stuffing, segmentation or MFA lesson) | Sources.
- Max sources.au_incidents.max_items. Never speculate on cause; if unknown, say "cause not disclosed".
- Place after section 4 (ACSC). If nothing: one line "No new publicised Australian incidents."

### 5. Podcast highlights
- WebFetch each feed in sources.podcasts.feeds (cloud curl is blocked). New = pubDate in window or GUID not in state.seen_episodes.
- Security Now: transcript URL in config ([HH:MM:SS] timestamps; read in parts with offset). Not posted yet -> state.pending_sn, retry next day.
- Others: show notes only, say "from show notes", never invent timestamps.
- 1-3 highlights per episode matched to config topics/vendors; each with "Why it matters to you" (network project specialist; AOS-CX lab; NaC/Ansible/Terraform learning; interview talking points).

## WEEKLY BLOCK (only on delivery.weekly_day)

### 6. Cloud what's new (networking, security, IaC) - last 7 days
- Azure: python3 -I D/cloud_check.py D/digest-config.yaml <7 days ago ISO>
- AWS / GCP: WebFetch sources.cloud_whats_new.aws / .gcp; keep networking/security/IaC items (keywords in config); skip region-only launches unless Australia.
- Max rules.max_cloud_items_per_provider per cloud; GA before preview. Dedupe with state.seen_cloud.

### 7. Software releases and end-of-life
- python3 -I D/eol_check.py D/digest-config.yaml S/state.json  (products with an endoflife ID; updates state.eol itself)
- Report new_releases and eol_soon (rules.eol_warning_days). Mark in_use products first.
- WebSearch each sources.weekly_release_web_check line for the last 7 days; dedupe with state.seen_releases.

## Email
- Gmail send_message to delivery.to, htmlBody (simple inline-styled HTML, tables OK), subject "Daily Network Digest - <Day DD Mon YYYY>" (+ " - Weekly" on the weekly day, + " - 🔴 ALERT" if any).
- Order: Top 3; 1 KEV; 2 Vendor advisories; 3 Cloud security bulletins; 4 ACSC; 4a Australian incidents; [weekly: 6 Cloud what's new; 7 Releases & EoL]; 5 Podcasts; footer (sources checked, anything broken, "ask Claude to update my digest").
- Empty section = one line. Quiet day (all empty): short "nothing today" email listing what was checked.
- Never include employer data or secrets.

## After sending
- Update S/state.json: last_run (ISO UTC), seen lists (keep last 300 each).
- Save the email HTML to S/latest-digest.html.
- Thread: no message on success; one short message if a source broke or the config was invalid.
