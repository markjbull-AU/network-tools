"""Match the config's watched versions against CVE record affected[] ranges (CVE JSON 5).
Rules: exact versions ("10.16.1060") or trains ("11.2.*").
If a record lists explicit version ranges, those decide (defaultStatus is ignored, as some
CNAs set defaultStatus=affected even for fixed builds). If it lists none, defaultStatus decides."""
import re

def vt(s):
    return tuple(int(x) for x in re.findall(r"\d+", str(s))) or (0,)

def _train_bounds(w):
    base = w.rstrip("*").rstrip(".")
    lo = vt(base); hi = lo[:-1] + (lo[-1], 10**9) if lo else (10**9,)
    return lo + (0,), lo + (10**9,)

def _in_range(entry, lo, hi):
    """Does [lo,hi] overlap the entry's affected range?"""
    start = entry.get("version", "0")
    s = (0,) if start in ("0", "*", "", None) else vt(start)
    if "lessThan" in entry:
        e = vt(entry["lessThan"]); incl = False
    elif "lessThanOrEqual" in entry:
        e = vt(entry["lessThanOrEqual"]); incl = True
    else:
        e = s; incl = True
    if entry.get("lessThan") == "*" or entry.get("lessThanOrEqual") == "*":
        e = (10**9,); incl = True
    return (s <= hi) and (lo < e or (incl and lo <= e))

def affected_watch(record, watched):
    """record: CVE JSON 5 dict. watched: list of {name, match, versions}. Returns list of 'name version' hits."""
    hits = []
    cna = record.get("containers", {}).get("cna", {})
    for a in cna.get("affected", []):
        text = f'{a.get("vendor","")} {a.get("product","")}'
        for w in watched:
            if not re.search(w["match"], text, re.I):
                continue
            for ver in w["versions"]:
                ver = str(ver)
                if ver.endswith("*"):
                    lo, hi = _train_bounds(ver)
                else:
                    lo = hi = vt(ver)
                vs = a.get("versions", [])
                if vs:
                    aff = [v for v in vs if v.get("status") == "affected" and _in_range(v, lo, hi)]
                    unaff_exact = [v for v in vs if v.get("status") == "unaffected" and lo == hi and _in_range(v, lo, hi)]
                    if aff and not unaff_exact:
                        hits.append(f'{w["name"]} {ver}')
                elif a.get("defaultStatus") == "affected":
                    hits.append(f'{w["name"]} {ver} (all versions listed as affected)')
    return sorted(set(hits))

def flag(on_kev, score, hits, min_cvss=7.0):
    if not hits:
        return ""
    if on_kev:
        return "ALERT"
    if score is not None and score >= min_cvss:
        return "WARNING"
    return ""

def cvss(d):
    """Highest CVSS (v4/v3.1/v3.0) from CNA + ADP containers."""
    best = (None, "")
    if not d:
        return best
    for blk in [d["containers"].get("cna", {})] + d["containers"].get("adp", []):
        for m in blk.get("metrics", []):
            for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                if k in m and m[k].get("baseScore") is not None and (best[0] is None or m[k]["baseScore"] > best[0]):
                    best = (m[k]["baseScore"], m[k].get("baseSeverity", "").upper())
    return best

def sort_key(m):
    return ({"ALERT": 0, "WARNING": 1}.get(m.get("flag"), 2), 0 if m.get("status") == "in_use" else 1, -(m.get("cvss") or 0))
