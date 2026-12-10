#!/usr/bin/env python3
"""4-hourly KEV/CVE alert check -> Slack. Pure Python, no AI.

What it does (each run):
  1. Reads what you watch from digest/digest-config.yaml (vendors -> products -> versions).
  2. CISA KEV: entries added in the last KEV_DAYS days for a watched vendor/product.
  3. CVE Program (cvelistV5 deltaLog): CVEs published in the last CVE_HOURS hours that
     affect one of YOUR watched versions with CVSS >= rules.flag_min_cvss.
  4. Drops anything already alerted (seen-state file: "CVE id|KEV or CVE" + date only, nothing
     personal). A CVE first alerted as 🟡 is alerted again as 🔴/🟠 if it later lands on KEV.
  5. Posts the new hits to Slack, one plain line each, then saves the seen-state.

Flags (one line per hit):
  🔴 on KEV and one of your watched versions is affected (ALERT)
  🟠 on KEV for a product you watch (actively exploited, version not confirmed)
  🟡 not on KEV, but your watched version is affected and CVSS >= flag_min_cvss (WARNING)

The Slack incoming webhook comes ONLY from the environment variable SLACK_WEBHOOK_URL
(a GitHub Secret in Actions). It is never printed. If it is not set, the run is a dry run:
lines are printed and the seen-state is not changed.

Usage:
  python3 -I alerts/alert_check.py [--config PATH] [--state PATH] [--dry-run] [--test]
    --dry-run  print what would be posted, do not post, do not save state
    --test     post one test line to Slack (checks the webhook), nothing else
"""
import argparse, concurrent.futures as cf, datetime as dt, json, os, sys, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "digest"))
import config_lib, versions  # noqa: E402  (reused from the digest)

KEV_DAYS = 3          # look-back for KEV dateAdded (overlap is fine: seen-state dedupes)
CVE_HOURS = 12        # look-back for newly published CVEs (runs are every 4h)
KEEP_DAYS = 90        # forget seen CVE ids after this many days
MAX_LINES = 25        # cap one Slack message; the rest are summarised
UA = {"User-Agent": "network-tools-alert-check"}

def get_json(url, timeout=60):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        return json.load(r)

def cve_record(src, cid):
    try:
        _, y, n = cid.split("-")
        return get_json(f'{src["cve_records"]}{y}/{n[:-3]}xxx/{cid}.json', timeout=20)
    except Exception:
        return None

def refine_product(c, p, rec):
    """KEV product text is often vague ("Multiple Products"): use the CVE record's affected list."""
    if rec and p["name"].startswith("Other "):
        for a in rec["containers"].get("cna", {}).get("affected", []):
            q = c.classify(a.get("vendor", ""), a.get("product", ""))
            if q and not q["name"].startswith("Other "):
                return q
    return p

def kev_hits(c, kev, seen, today):
    src = c.raw["sources"]; watched = c.watched(); kev_min = c.rules["kev_min_cvss"]
    since = (today - dt.timedelta(days=KEV_DAYS)).isoformat()
    out = []
    for v in kev["vulnerabilities"]:
        cid = v["cveID"]
        if v["dateAdded"] < since or f"{cid}|KEV" in seen:
            continue
        p = c.classify(v["vendorProject"], v["product"])
        if not p:
            continue
        rec = cve_record(src, cid)
        p = refine_product(c, p, rec)
        score, _ = versions.cvss(rec)
        hits = versions.affected_watch(rec, watched) if rec else []
        if score is not None and score < kev_min and not hits:
            continue
        name = v["product"] if p["name"].startswith("Other ") else p["name"]
        out.append({"cve": cid, "vendor": p["vendor"], "product": name, "kev": True,
                    "hits": hits, "cvss": score, "due": v.get("dueDate"),
                    "ransomware": v.get("knownRansomwareCampaignUse") == "Known"})
    return out

def cve_hits(c, kev_ids, seen, now):
    src = c.raw["sources"]; watched = c.watched(); fmin = c.rules["flag_min_cvss"]
    if not watched:
        return []
    since = (now - dt.timedelta(hours=CVE_HOURS)).strftime("%Y-%m-%dT%H:%M:%S")
    delta = get_json(src["cve_records"] + "deltaLog.json")
    ids = sorted({x["cveId"] for e in delta if e.get("fetchTime", "") >= since
                  for x in e.get("new", [])} - kev_ids)
    ids = [i for i in ids if f"{i}|CVE" not in seen]
    out = []
    with cf.ThreadPoolExecutor(16) as ex:
        for rec in ex.map(lambda i: cve_record(src, i), ids):
            if not rec:
                continue
            hits = versions.affected_watch(rec, watched)
            score, _ = versions.cvss(rec)
            if not hits or score is None or score < fmin:
                continue
            p = name = None
            for a in rec["containers"].get("cna", {}).get("affected", []):
                p = c.classify(a.get("vendor", ""), a.get("product", ""))
                if p:
                    name = a.get("product", "") if p["name"].startswith("Other ") else p["name"]
                    break
            if not p:
                continue
            out.append({"cve": rec["cveMetadata"]["cveId"], "vendor": p["vendor"], "product": name,
                        "kev": False, "hits": hits, "cvss": score, "due": None, "ransomware": False})
    return out

def line(h):
    emoji = "🔴" if h["kev"] and h["hits"] else ("🟠" if h["kev"] else "🟡")
    parts = [f'{emoji} {h["cve"]}', f'{h["vendor"]} {h["product"]}']
    parts.append("KEV" if h["kev"] else "not on KEV")
    if h["hits"]:
        parts.append("affects " + "; ".join(h["hits"]))
    if h["cvss"] is not None:
        parts.append(f'CVSS {h["cvss"]}')
    if h["ransomware"]:
        parts.append("ransomware use known")
    if h["due"]:
        parts.append(f'fix by {h["due"]}')
    parts.append(f'https://nvd.nist.gov/vuln/detail/{h["cve"]}')
    return ", ".join(parts)

def sort_key(h):
    return (0 if h["kev"] and h["hits"] else 1 if h["kev"] else 2, -(h["cvss"] or 0), h["cve"])

def post_slack(text):
    """POST to the webhook from SLACK_WEBHOOK_URL. Never prints the URL."""
    url = os.environ.get("SLACK_WEBHOOK_URL", "").strip()
    if not url:
        raise RuntimeError("SLACK_WEBHOOK_URL is not set")
    if not url.startswith("https://hooks.slack.com/"):
        raise RuntimeError("SLACK_WEBHOOK_URL does not look like a Slack incoming webhook")
    req = urllib.request.Request(url, data=json.dumps({"text": text}).encode(),
                                 headers={"Content-Type": "application/json", **UA}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            if r.status != 200:
                raise RuntimeError(f"Slack answered HTTP {r.status}")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Slack answered HTTP {e.code}") from None
    except urllib.error.URLError as e:
        raise RuntimeError(f"Could not reach Slack ({type(e.reason).__name__})") from None

def load_state(path):
    try:
        s = json.load(open(path))
        return s if isinstance(s.get("seen"), dict) else {"seen": {}}
    except Exception:
        return {"seen": {}}

def save_state(path, state, today):
    cutoff = (today - dt.timedelta(days=KEEP_DAYS)).isoformat()
    state["seen"] = {k: d for k, d in sorted(state["seen"].items()) if d >= cutoff}
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as f:
        json.dump(state, f, indent=1)

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default=os.path.join(ROOT, "digest", "digest-config.yaml"))
    ap.add_argument("--state", default=os.path.join(HERE, "state", "seen.json"))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--test", action="store_true")
    a = ap.parse_args()
    has_hook = bool(os.environ.get("SLACK_WEBHOOK_URL", "").strip())

    if a.test:
        if not has_hook:
            sys.exit("TEST FAILED: SLACK_WEBHOOK_URL is not set")
        post_slack("✅ network-tools alert check: Slack webhook works (test message, no CVE).")
        print("Test message posted to Slack.")
        return

    try:
        c = config_lib.load(a.config, require_delivery=False)
    except config_lib.ConfigError as e:
        print("CONFIG ERROR"); [print(" -", x) for x in e.args[0]]
        sys.exit(2)

    now = dt.datetime.now(dt.timezone.utc); today = now.date()
    state = load_state(a.state); seen = state["seen"]
    kev = get_json(c.raw["sources"]["kev"])
    kev_ids = {v["cveID"] for v in kev["vulnerabilities"]}
    hits = kev_hits(c, kev, seen, today) + cve_hits(c, kev_ids, seen, now)
    hits.sort(key=sort_key)
    print(f"KEV catalogue {kev.get('catalogVersion')}, watched versions: "
          f"{[(w['name'], w['versions']) for w in c.watched()]}, new hits: {len(hits)}")

    if not hits:
        print("Nothing new. No Slack post.")
        if has_hook and not a.dry_run:
            save_state(a.state, state, today)   # keeps the cache fresh and prunes old ids
        return
    lines = [line(h) for h in hits]
    shown = lines[:MAX_LINES]
    if len(lines) > MAX_LINES:
        shown.append(f"…and {len(lines) - MAX_LINES} more (see the Daily Network Digest)")
    text = "\n".join(shown)
    print(text)

    if a.dry_run or not has_hook:
        print("DRY RUN: nothing posted, seen-state unchanged." if a.dry_run
              else "SLACK_WEBHOOK_URL not set: dry run, nothing posted, seen-state unchanged.")
        return
    post_slack(text)                      # raises on failure, so state is only saved after a good post
    for h in hits:
        seen[f'{h["cve"]}|{"KEV" if h["kev"] else "CVE"}'] = today.isoformat()
    save_state(a.state, state, today)
    print(f"Posted {len(hits)} line(s) to Slack. Seen-state now holds {len(state['seen'])} entries.")

if __name__ == "__main__":
    main()
