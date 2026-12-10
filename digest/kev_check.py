#!/usr/bin/env python3
"""CISA KEV items for watched vendors/products, with version flags (config v2).
Usage: python3 -I kev_check.py <config.yaml> <days_back>
  days_back = 0 -> whole KEV catalogue, watched-version hits only (use when versions change)."""
import json, sys, os, urllib.request, datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import versions, config_lib

def get(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.load(r)

def main():
    c = config_lib.load(sys.argv[1]); src = c.raw["sources"]
    days = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    watched = c.watched(); kev_min = c.rules["kev_min_cvss"]; fmin = c.rules["flag_min_cvss"]
    since = "0000" if days == 0 else (datetime.date.today() - datetime.timedelta(days=days)).isoformat()
    kev = get(src["kev"]); out = []
    for v in kev["vulnerabilities"]:
        if v["dateAdded"] < since:
            continue
        p = c.classify(v["vendorProject"], v["product"])
        if not p and not c.vendor_watched(v["vendorProject"]):
            continue
        _, y, n = v["cveID"].split("-")
        try:
            rec = get(f'{src["cve_records"]}{y}/{n[:-3]}xxx/{v["cveID"]}.json')
        except Exception:
            rec = None
        if not p:   # watched vendor, vague KEV product text (e.g. "Multiple Products"): use the CVE record
            p = c.classify_record(rec)
            if not p:
                continue
        if rec and p["name"].startswith("Other "):   # KEV text is vague (e.g. "Multiple Products"): use the CVE record
            for a in rec["containers"].get("cna", {}).get("affected", []):
                q = c.classify(a.get("vendor", ""), a.get("product", ""))
                if q and not q["name"].startswith("Other "):
                    p = q; break
        score, sev = versions.cvss(rec)
        hits = versions.affected_watch(rec, watched) if rec else []
        if days == 0 and not hits:
            continue
        if score is not None and score < kev_min and not (hits and score >= fmin):
            continue
        out.append({"flag": versions.flag(True, score, hits, fmin), "your_versions_affected": hits,
                    "cve": v["cveID"], "vendor": p["vendor"], "product": p["name"], "status": p["status"],
                    "kev_product_text": f'{v["vendorProject"]} {v["product"]}', "name": v["vulnerabilityName"],
                    "kev_added": v["dateAdded"], "kev_due": v.get("dueDate"), "ransomware": v.get("knownRansomwareCampaignUse"),
                    "cvss": score, "severity": sev or "UNKNOWN (no CVSS published yet)",
                    "description": v["shortDescription"], "nvd": f'https://nvd.nist.gov/vuln/detail/{v["cveID"]}'})
    out.sort(key=versions.sort_key)
    print(json.dumps({"kev_catalog": kev["catalogVersion"], "since": since, "matches": out}, indent=1))

main()
