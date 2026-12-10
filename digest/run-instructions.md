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
Monthly day: the first weekly_day of each month (weekly_day and Brisbane date day-of-month <= 7) - also adds the MONTHLY block.

## 0. Validate the config (always first)
- python3 -I D/config_lib.py D/digest-config.yaml
- Exit code 2 = broken. Save the error lines to S/latest-digest.html (for the Slack task). Then send ONLY a short email: subject "Daily Network Digest - <date> - CONFIG ERROR",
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

### 4b. Big internet and cloud outages, BGP incidents (sources.outages)
- WebFetch each status feed; keep incidents (not scheduled maintenance) started or updated since last_run that meet sources.outages.big_means.
- WebFetch the BGP/analysis sources; WebSearch (standard) sources.outages.news_search for the last 24 h.
- One row per event: Provider/network | What happened | Regions (flag Australian regions) | Start-end (Brisbane time, "ongoing" if open) | Status | Link.
- Dedupe with state.seen_outages = {event key: last status}; show again only if status changed (e.g. resolved, root cause published), marked "Update".
- Max sources.outages.max_items. If nothing: one line "No major outages or BGP incidents."

## WEEKLY BLOCK (only on delivery.weekly_day)

### 6. Cloud what's new (networking, security, IaC) - last 7 days
- Azure: python3 -I D/cloud_check.py D/digest-config.yaml <7 days ago ISO>
- AWS / GCP: WebFetch sources.cloud_whats_new.aws / .gcp; keep networking/security/IaC items (keywords in config); skip region-only launches unless Australia.
- Max rules.max_cloud_items_per_provider per cloud; GA before preview. Dedupe with state.seen_cloud.

### 7. Software releases and end-of-life
- python3 -I D/eol_check.py D/digest-config.yaml S/state.json  (products with an endoflife ID; updates state.eol itself)
- Report new_releases and eol_soon (rules.eol_warning_days). Mark in_use products first.
- WebSearch each sources.weekly_release_web_check line for the last 7 days; dedupe with state.seen_releases.

### 8. Threat intel: attacks on network edge devices (sources.threat_intel)
- WebFetch each feed; posts from the last 7 days.
- A short paragraph (3-5 sentences): which edge devices (sources.threat_intel.edge_devices) threat actors are targeting this week, how (initial access, persistence, exploit or credential use) and the practical takeaway for a network engineer. Cite posts inline.
- Then a table of reports that name an in_use product only: Report | Actor | in_use product | What they do | Link. If none: one line "No reports naming your in-use products."
- Dedupe with state.seen_threat_intel (post URLs).

### 9. Vendor field notices and bug advisories (in_use products only, sources.field_notices)
- For each vendor in sources.field_notices.web_search_domains with an in_use product: WebSearch the product name + "field notice OR advisory OR known issue OR certificate expir" for the last 7 days with those allowed_domains.
- Claude Code: fetch anthropic_changelog; report only breaking changes, regressions or security fixes in the last 7 days.
- Non-CVE items only (CVEs are sections 1-2). Columns: Product | Notice | Affects | Action | Link. Dedupe with state.seen_field_notices.
- If none: one line "No field notices for your in-use products."

## MONTHLY BLOCK (only on the first weekly_day of the month)

### 10. ASD ISM, Essential Eight and SOCI changes (sources.au_governance)
- WebSearch each au_governance search line for the last month (cyber.gov.au blocks direct fetch); WebFetch the CISC page; include ISM/E8/SOCI items from ACSC emails since the last monthly run.
- Per item: Framework (ISM / Essential Eight / SOCI) | What changed (1-2 lines) | Effective date | What it means for network work (controls, logging, MFA, patching, critical infrastructure obligations) | Link.
- Dedupe with state.seen_governance. If nothing new: one line "No ISM, Essential Eight or SOCI changes this month."

## Email
- Gmail send_message to delivery.to, htmlBody (simple inline-styled HTML, tables OK), subject "Daily Network Digest - <Day DD Mon YYYY>" (+ " - Weekly" on the weekly day, " - Weekly + Monthly" on the monthly day, + " - 🔴 ALERT" if any).
- Order: Top 3; 1 KEV; 2 Vendor advisories; 3 Cloud security bulletins; 4 ACSC; 4a Australian incidents; 4b Outages and BGP; [weekly: 6 Cloud what's new; 7 Releases & EoL; 8 Threat intel; 9 Field notices]; [monthly: 10 ISM / Essential Eight / SOCI]; 5 Podcasts; footer (sources checked, anything broken, "ask Claude to update my digest").
- Empty section = one line. Quiet day (all empty): short "nothing today" email listing what was checked.
- Never include employer data or secrets.

## Slack copy (done by a SEPARATE scheduled task at 6:15 AM, not by the email run)
The email run's session has no Slack connector, so it does not post to Slack. It only needs to save S/latest-digest.html (and on a
CONFIG ERROR day, still save a short S/latest-digest.html containing the error lines). The "Slack copy" task then reads
S/latest-digest.html (skip if its date is not today: post "⚠️ No digest was produced today" instead) and follows these steps.
- Read the resolved channel ID with config_lib (python3 -I -c "import sys; sys.path.insert(0,'D'); import config_lib; print(config_lib.load('D/digest-config.yaml').raw['delivery']['slack_channel'])"). Empty = skip Slack and say "Slack copy skipped: no channel set" in the footer.
- Post with the Slack connector (mcp__Slack__slack_send_message). Never use or store a webhook here, and never put the channel ID in the repo.
- Main post (short, phone-friendly, max ~10 lines):
  `📰 *Daily Network Digest, <Day DD Mon>*` + labels ` · 📅 Weekly` / ` · 🗓 Monthly` on those days, then counts `🔴 n ALERT  🟠 n WARNING` (from sections 1-2).
  Then 3-5 bullets = the email's Top 3 plus any ALERT/WARNING rows and big outages, each one line with a link. Quiet day: one line "Quiet day - nothing qualified" + what was checked.
- Thread reply (thread_ts = main post ts): the full digest as Slack markdown, one reply per group to stay under 5,000 characters per message:
  1) Security: sections 1-4 (KEV, vendor advisories, cloud bulletins, ACSC); 2) 4a AU incidents + 4b Outages/BGP;
  3) on weekly days `📅 Weekly`: 6-9; 4) on monthly days `🗓 Monthly`: 10; 5) 5 Podcasts + footer.
  Use short tables or bullets with links; empty sections = one line. Same content as the email - no extra items.
- CONFIG ERROR day: read delivery.slack_channel straight from S/digest-config.local.yaml and post only "⚠️ Daily Network Digest - CONFIG ERROR" + the error lines (no thread).
- If the Slack post fails, the email is unaffected.

## After sending
- Update S/state.json: last_run (ISO UTC), seen lists (keep last 300 each).
- Save the email HTML to S/latest-digest.html.
- Thread: no message on success; one short message if a source broke or the config was invalid.
