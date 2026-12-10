#!/usr/bin/env python3
"""Hourly provider outage alert check -> Slack #alerts-outages. Pure Python, no AI.

Reads the status feeds in digest/digest-config.yaml (sources.outages.status_feeds: AWS, Azure,
Google Cloud, Microsoft 365, Cloudflare, Claude) and posts:
  🌐 once when a NEW incident starts, and
  ✅ once when that incident is resolved.

Only "big" incidents alert (see sources.outages.big_means):
  - in an Australian region (ap-southeast-2/4, Australia East/Southeast/Central, australia-southeast1/2,
    Sydney, Melbourne, ...), or
  - multi-region / global / provider-wide, or
  - on a product you have as status: in_use (e.g. Claude), or
  - any incident on Azure or Microsoft 365 public status pages (they only list widespread issues).
Scheduled maintenance is always skipped.

State (alerts/state/outages.json, kept in the GitHub Actions cache): incident keys (feed + incident
URL or service-region), titles and times. Public data only, nothing personal.

The webhook comes ONLY from SLACK_WEBHOOK_OUTAGES (a GitHub Secret). It is never printed.
Without it, the run is a dry run: lines are printed, state is not changed.

Usage:
  python3 -I alerts/outage_check.py [--config PATH] [--state PATH] [--dry-run] [--test]
"""
import argparse, datetime as dt, email.utils, html, json, os, re, sys, urllib.request
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "digest"))
sys.path.insert(0, HERE)
import config_lib  # noqa: E402
import slack_post  # noqa: E402

HOOK = "SLACK_WEBHOOK_OUTAGES"
NEW_HOURS = 24        # an incident must have changed in the last 24 h to count as new
SHORT_HOURS = 3       # started AND resolved between checks within 3 h -> one ✅ line
OPEN_MAX_DAYS = 7     # forget an open incident with no resolve after 7 days
DONE_KEEP_DAYS = 30
BNE = dt.timezone(dt.timedelta(hours=10), "Brisbane")   # Brisbane has no daylight saving
UA = {"User-Agent": "network-tools-alert-check"}

AU_RX = re.compile(r"ap-southeast-[24]\b|australia[\s\-_]?(east|southeast|central)|australia-southeast[12]"
                   r"|\b(sydney|melbourne|brisbane|perth|adelaide|canberra|australia|australian)\b", re.I)
AU_CODE_RX = re.compile(r"\b(SYD|MEL|BNE|PER|ADL|CBR)\b")      # Cloudflare data centre codes, upper case only
WIDE_RX = re.compile(r"multi[\s\-]?region|multiple regions|all regions|global(ly)?\b|worldwide|world-wide"
                     r"|provider[\s\-]wide|\bmultiple (locations|geographies)\b|across (all|multiple) regions"
                     r"|affected locations:\s*(global|multi-region)", re.I)
MAINT_RX = re.compile(r"\bmaintenance\b", re.I)                                     # titles
MAINT_BODY_RX = re.compile(r"scheduled maintenance|planned maintenance|maintenance window", re.I)
SP_STATUS_RX = re.compile(r"<(?:b|strong)>\s*([A-Za-z ]+?)\s*</(?:b|strong)>", re.I)
SP_MAINT = {"scheduled", "in progress", "verifying", "completed"}
SP_DONE = {"resolved", "postmortem", "completed"}
ALWAYS_BIG = {"azure", "microsoft 365"}            # these status pages only list widespread incidents
ACTIVE_ONLY = {"azure", "microsoft 365"}           # feeds that drop an incident when it is over
BOILERPLATE_RX = re.compile(r"This site is updated when service issues are preventing", re.I)

def now_utc():
    return dt.datetime.now(dt.timezone.utc)

def text_of(el):
    return "" if el is None else "".join(el.itertext()) if len(el) else (el.text or "")

def strip_html(s):
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", s or ""))).strip()

def parse_time(s):
    s = (s or "").strip()
    if not s:
        return None
    try:
        t = email.utils.parsedate_to_datetime(s)
    except (TypeError, ValueError):
        try:
            t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)

def fetch(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30) as r:
        return r.read()

def items(raw):
    """RSS <item> or Atom <entry> -> dicts: id, title, link, time, body (raw HTML)."""
    root = ET.fromstring(raw)
    out = []
    for el in root.iter():
        tag = el.tag.split("}")[-1]
        if tag not in ("item", "entry"):
            continue
        f = {c.tag.split("}")[-1]: c for c in el}
        link = f.get("link")
        href = (link.get("href") if link is not None and link.get("href") else text_of(link)).strip()
        body = text_of(f.get("description")) or text_of(f.get("content")) or text_of(f.get("summary"))
        when = parse_time(text_of(f.get("pubDate")) or text_of(f.get("updated")) or text_of(f.get("published")))
        out.append({"id": (text_of(f.get("guid")) or text_of(f.get("id")) or href).strip(),
                    "title": strip_html(text_of(f.get("title"))), "link": href, "time": when, "body": body})
    return out

def classify(feed, it):
    """Return (key, status, scope, title) where status is open | resolved | maintenance."""
    name = feed.lower(); title = it["title"]; body = it["body"]; plain = strip_html(body)
    scope = ""
    if name == "aws":
        frag = it["id"].split("#")[-1]                      # e.g. ec2-ap-southeast-2_1789468030
        svc_region = frag.rsplit("_", 1)[0] if "_" in frag else frag
        key = f"AWS|{svc_region}"
        m = re.search(r"([a-z]{2}(?:-gov)?-[a-z]+-\d)$", svc_region)
        scope = m.group(1) if m else ("global" if svc_region.endswith("global") else "")
        resolved = re.search(r"operating normally|\[resolved\]", title, re.I)
        status = "resolved" if resolved else "open"
        title = re.sub(r"^(Service is operating normally|Informational message|Service disruption|"
                       r"Service degradation|Service impact)\s*:\s*", "", title, flags=re.I)
        title = re.sub(r"\[resolved\]\s*", "", title, flags=re.I)
    elif "status.cloud.google.com" in it["link"] or name == "google cloud":
        key = f"{feed}|{it['link'] or it['id'].split('.')[0]}"
        status = "resolved" if re.match(r"\s*resolved\b", title, re.I) else "open"
        title = re.sub(r"^\s*(RESOLVED|UPDATE|MITIGATED)\s*:\s*", "", title, flags=re.I)
        m = re.search(r"Affected locations:\s*([^<\n]+)", body) or re.search(r"Affected locations:\s*(.+?)(?:  |$)", plain)
        scope = m.group(1).strip()[:120] if m else ""
    else:   # Statuspage (Cloudflare, Claude) and simple active-only feeds (Azure, Microsoft 365)
        key = f"{feed}|{it['link'] if it['link'] and 'incidents/' in it['link'] else it['id'] or it['title']}"
        latest = SP_STATUS_RX.search(body or "")
        word = latest.group(1).strip().lower() if latest else ""
        if word in SP_MAINT and word != "completed" or MAINT_RX.search(title) or MAINT_BODY_RX.search(plain[:300]):
            status = "maintenance"
        elif word in SP_DONE:
            status = "resolved"
        else:
            status = "open"
    if MAINT_RX.search(title) and status == "open":
        status = "maintenance"
    return key, status, scope, title

def why_big(cfg, feed, title, scope, body):
    text = f"{title} {scope} {strip_html(body)[:1500]}"
    reasons = []
    if AU_RX.search(text) or AU_CODE_RX.search(f"{title} {scope}"):
        reasons.append("AU region")
    if WIDE_RX.search(text) or scope.lower() in ("global",):
        reasons.append("multi-region/global")
    if any(p.get("status") == "in_use" and p["rx"].search(f"{feed} {title}") for v in cfg.vendors for p in v["prods"]):
        reasons.append("in use")
    if feed.lower() in ALWAYS_BIG:
        reasons.append("provider-wide")
    return reasons

def bne(t):
    return t.astimezone(BNE).strftime("%a %H:%M") if t else "?"

def where(feed, scope):
    return f"{feed} {scope}".strip() if scope and scope.lower() not in feed.lower() else feed

def load_state(path):
    try:
        s = json.load(open(path))
        if isinstance(s.get("open"), dict) and isinstance(s.get("done"), dict):
            return s
    except Exception:
        pass
    return {"open": {}, "done": {}}

def save_state(path, s, now):
    s["open"] = {k: v for k, v in s["open"].items()
                 if parse_time(v.get("started")) and now - parse_time(v["started"]) < dt.timedelta(days=OPEN_MAX_DAYS)}
    s["done"] = {k: d for k, d in s["done"].items()
                 if parse_time(d) and now - parse_time(d) < dt.timedelta(days=DONE_KEEP_DAYS)}
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as f:
        json.dump(s, f, indent=1, sort_keys=True)

def check(cfg, state, now, feeds, fetcher=fetch):
    """Return (lines, new_state, errors). Pure apart from fetcher."""
    s = json.loads(json.dumps(state)); lines = []; errors = []
    for fd in feeds:
        feed = fd["name"]; url = fd.get("rss") or fd.get("atom") or fd.get("url")
        try:
            its = items(fetcher(url))
        except Exception as e:
            errors.append(f"{feed}: feed not read ({type(e).__name__})"); continue
        present = set()
        # oldest first, so an incident's latest item decides its status
        for it in sorted(its, key=lambda x: x["time"] or dt.datetime.min.replace(tzinfo=dt.timezone.utc)):
            if BOILERPLATE_RX.search(it["body"] or ""):
                continue
            key, status, scope, title = classify(feed, it)
            present.add(key)
            t = it["time"] or now
            if status == "maintenance":
                continue
            if key in s["open"]:
                if status == "resolved":
                    o = s["open"].pop(key)
                    s["done"][key] = now.isoformat()
                    lines.append(f"✅ Resolved: {where(feed, o.get('scope', ''))}: {o['title']} "
                                 f"(started {bne(parse_time(o['started']))}, resolved {bne(t)} Brisbane) {o.get('link', '')}".strip())
                continue
            done_at = parse_time(s["done"].get(key))
            if done_at and t <= done_at:
                continue
            reasons = why_big(cfg, feed, title, scope, it["body"])
            if not reasons:
                continue
            if status == "open" and now - t < dt.timedelta(hours=NEW_HOURS):
                s["open"][key] = {"feed": feed, "title": title[:200], "scope": scope, "started": t.isoformat(),
                                  "link": it["link"] if "incidents/" in it["link"] else ""}
                s["done"].pop(key, None)
                lines.append(f"🌐 {where(feed, scope)}: {title} (started {bne(t)} Brisbane; {', '.join(reasons)}) "
                             f"{s['open'][key]['link']}".strip())
            elif status == "resolved" and now - t < dt.timedelta(hours=SHORT_HOURS):
                s["done"][key] = now.isoformat()
                lines.append(f"✅ {where(feed, scope)}: {title} (started and resolved between checks, "
                             f"resolved {bne(t)} Brisbane; {', '.join(reasons)}) "
                             f"{it['link'] if 'incidents/' in it['link'] else ''}".strip())
            else:
                s["done"].setdefault(key, now.isoformat())   # old history: remember, never alert
        if feed.lower() in ACTIVE_ONLY:                     # gone from an active-only feed = resolved
            for key in [k for k, o in s["open"].items() if o["feed"] == feed and k not in present]:
                o = s["open"].pop(key); s["done"][key] = now.isoformat()
                lines.append(f"✅ Resolved: {where(feed, o.get('scope', ''))}: {o['title']} "
                             f"(started {bne(parse_time(o['started']))}, cleared by {bne(now)} Brisbane)")
    return lines, s, errors

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default=os.path.join(ROOT, "digest", "digest-config.yaml"))
    ap.add_argument("--state", default=os.path.join(HERE, "state", "outages.json"))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--test", action="store_true")
    a = ap.parse_args()
    hook = slack_post.has_hook(HOOK)

    if a.test:
        if not hook:
            sys.exit(f"TEST FAILED: {HOOK} is not set")
        slack_post.post("✅ network-tools outage check: Slack webhook works (test message, no incident).", HOOK)
        print("Test message posted to Slack.")
        return

    try:
        cfg = config_lib.load(a.config, require_delivery=False)
        feeds = cfg.raw["sources"]["outages"]["status_feeds"]
    except config_lib.ConfigError as e:
        print("CONFIG ERROR"); [print(" -", x) for x in e.args[0]]
        sys.exit(2)
    except (KeyError, TypeError):
        sys.exit("CONFIG ERROR: sources.outages.status_feeds is missing")

    now = now_utc()
    state = load_state(a.state)
    first_run = not state["open"] and not state["done"]
    lines, new_state, errors = check(cfg, state, now, feeds)
    for e in errors:
        print("WARNING:", e)
    print(f"Feeds: {len(feeds)}, read OK: {len(feeds) - len(errors)}, open incidents tracked: "
          f"{len(new_state['open'])}, new lines: {len(lines)}{' (first run: history baselined)' if first_run else ''}")
    if lines:
        print("\n".join(lines))
    if a.dry_run or not hook:
        print("DRY RUN: nothing posted, state unchanged." if a.dry_run
              else f"{HOOK} not set: dry run, nothing posted, state unchanged.")
        return
    if lines:
        extra = [f"…and {len(lines) - 25} more"] if len(lines) > 25 else []
        slack_post.post("\n".join(lines[:25] + extra), HOOK)      # raises on failure, so state is only saved after a good post
        print(f"Posted {len(lines)} line(s) to Slack.")
    save_state(a.state, new_state, now)
    if errors and len(errors) == len(feeds):
        sys.exit("No status feed could be read")

if __name__ == "__main__":
    main()
