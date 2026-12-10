#!/usr/bin/env python3
"""Vendor CVEs (all CNAs, via CVE Program deltaLog) for watched products, by status (config v2).
Usage: python3 -I psirt_check.py <config.yaml> <since ISO UTC> [--all-severities VENDOR]
  in_use products: CVSS >= rules.in_use_min_cvss; interest: >= rules.interest_min_cvss;
  watched versions affected: >= rules.flag_min_cvss.
  --all-severities "Microsoft" = any CVSS for that vendor (cloud security bulletins)."""
import sys, os, json, urllib.request, concurrent.futures as cf
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import versions, config_lib

c = config_lib.load(sys.argv[1]); since = sys.argv[2]; src = c.raw["sources"]
allsev = sys.argv[4] if len(sys.argv) > 4 and sys.argv[3] == "--all-severities" else None
watched = c.watched(); fmin = c.rules["flag_min_cvss"]
with urllib.request.urlopen(src["cve_records"] + "deltaLog.json", timeout=60) as r:
    delta = json.load(r)
try:
    with urllib.request.urlopen(src["kev"], timeout=60) as r:
        kev_ids = {v["cveID"] for v in json.load(r)["vulnerabilities"]}
except Exception:
    kev_ids = set()
ids = sorted({x["cveId"] for e in delta if e["fetchTime"] >= since for x in e.get("new", [])})

def get(cid):
    _, y, n = cid.split("-")
    try:
        with urllib.request.urlopen(f"{src['cve_records']}{y}/{n[:-3]}xxx/{cid}.json", timeout=20) as r:
            return json.load(r)
    except Exception:
        return None

out = []
with cf.ThreadPoolExecutor(16) as ex:
    for d in ex.map(get, ids):
        if not d: continue
        cna = d["containers"].get("cna", {})
        p = None
        for a in cna.get("affected", []):
            p = c.classify(a.get("vendor", ""), a.get("product", ""))
            if p: break
        if not p: continue
        if allsev and p["vendor"] != allsev: continue
        s, sev = versions.cvss(d)
        hits = versions.affected_watch(d, watched)
        cid = d["cveMetadata"]["cveId"]
        if not allsev:
            if s is None: continue
            if not (s >= c.min_cvss(p["status"]) or (hits and s >= fmin)): continue
        desc = next((x["value"] for x in cna.get("descriptions", []) if x.get("lang", "").startswith("en")), "")
        out.append({"flag": versions.flag(cid in kev_ids, s, hits, fmin), "your_versions_affected": hits,
                    "on_kev": cid in kev_ids, "cve": cid, "vendor": p["vendor"], "product": p["name"],
                    "status": p["status"], "cvss": s, "severity": sev, "title": cna.get("title", ""),
                    "description": desc[:400], "published": d["cveMetadata"].get("datePublished"),
                    "vendor_links": [r["url"] for r in cna.get("references", [])][:3]})
out.sort(key=versions.sort_key)
print(json.dumps({"since": since, "new_cves_scanned": len(ids), "matches": out}, indent=1))
