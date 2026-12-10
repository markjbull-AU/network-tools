#!/usr/bin/env python3
"""New releases + upcoming end-of-life for watched OSes from endoflife.date (GitHub raw).
Usage: python3 -I eol_check.py <config.yaml> <state.json>
Updates state.json key 'eol' (latest seen per cycle, EoL warnings already sent).
First run per product = baseline (no 'new release' items, EoL warnings still shown)."""
import sys, os, json, datetime, urllib.request, yaml
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_lib
c = config_lib.load(sys.argv[1]); sp = sys.argv[2]
cfg = {"eol_warning_days": c.rules["eol_warning_days"], "endoflife_date": c.endoflife_ids()}
base = c.raw["sources"]["endoflife"]
state = json.load(open(sp)); st = state.setdefault("eol", {"latest": {}, "warned": []})
today = datetime.date.today(); horizon = today + datetime.timedelta(days=cfg["eol_warning_days"])
out = {"new_releases": [], "eol_soon": [], "errors": []}
for slug, name in cfg["endoflife_date"].items():
    try:
        with urllib.request.urlopen(f"{base}{slug}.md", timeout=30) as r:
            fm = yaml.safe_load(r.read().decode().split("---")[1])
    except Exception as e:
        out["errors"].append(f"{slug}: {e}"); continue
    first = slug not in st["latest"]; seen = st["latest"].setdefault(slug, {})
    for rel in fm.get("releases", []):
        cyc = str(rel["releaseCycle"]); latest = str(rel.get("latest", "") or f'{cyc} (train)')
        if seen.get(cyc) != latest:
            if not first:
                out["new_releases"].append({"product": name, "train": cyc, "version": latest,
                    "date": str(rel.get("latestReleaseDate", "")), "link": rel.get("link")})
            seen[cyc] = latest
        for field, label in (("eoas", "end of active support"), ("eol", "end of life")):
            dt = rel.get(field)
            if isinstance(dt, datetime.date) and today <= dt <= horizon:
                key = f"{slug}:{cyc}:{field}:{dt}"
                if key not in st["warned"]:
                    out["eol_soon"].append({"product": name, "train": cyc, "milestone": label, "date": str(dt),
                        "days_left": (dt - today).days, "latest": latest})
                    st["warned"].append(key)
json.dump(state, open(sp, "w"), indent=1)
print(json.dumps(out, indent=1))
