#!/usr/bin/env python3
"""Azure updates filter. Usage: python3 -I cloud_check.py <config.yaml> <since ISO UTC e.g. 2026-12-07T19:50:00Z>"""
import sys, os, re, json, urllib.request, datetime, email.utils, xml.etree.ElementTree as ET, yaml
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_lib
_c = config_lib.load(sys.argv[1])
cfg = dict(_c.raw["sources"]["cloud_whats_new"], max_items_per_cloud=_c.rules["max_cloud_items_per_provider"])
since = datetime.datetime.fromisoformat(sys.argv[2].replace("Z", "+00:00"))
kw = re.compile(r"\b(?:" + re.sub(r"\s*\|\s*", "|", cfg["keywords"].strip()) + ")", re.I)
NETCATS = {"Networking", "Security", "Network Watcher", "Application Gateway", "Virtual Network",
           "Azure Firewall", "Azure Front Door", "Azure DNS", "VPN Gateway", "ExpressRoute", "Load Balancer"}
with urllib.request.urlopen(cfg["azure"], timeout=30) as r:
    root = ET.fromstring(r.read())
out = []
for it in root.findall(".//item"):
    d = email.utils.parsedate_to_datetime(it.findtext("pubDate"))
    if d < since:
        continue
    cats = [c.text for c in it.findall("category")]
    if any(s in cats for s in cfg["skip_status"]):
        continue
    title = it.findtext("title"); desc = re.sub("<[^>]+>", " ", it.findtext("description") or "")
    hit_cat = bool(NETCATS & set(cats)); hit_kw = kw.search(title)
    if hit_cat or hit_kw:
        out.append({"date": d.isoformat(), "title": title, "link": it.findtext("link"),
                    "categories": cats, "why_matched": "category" if hit_cat else "keyword:" + hit_kw.group(0),
                    "summary": " ".join(desc.split())[:400]})
print(json.dumps({"azure": out[:cfg["max_items_per_cloud"] * 2], "total_matched": len(out)}, indent=1))
