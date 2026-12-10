"""Load + validate digest-config.yaml (v2: vendors -> products -> versions) and build matchers.
CLI: python3 -I config_lib.py <config.yaml>   -> prints OK summary, or errors and exits 2.

delivery.to may be "env:NAME" so no address is stored in the (public) repo. It is resolved from
  1. environment variable NAME (e.g. DIGEST_TO), else
  2. delivery.to in <config dir>/digest-config.local.yaml (git-ignored, kept outside the repo)."""
import os, re, sys, yaml

STATUSES = {"in_use", "interest"}
OTHERS = {"interest", "ignore"}
VER_RX = re.compile(r"^[A-Za-z]{0,2}[0-9][0-9A-Za-z.\-]*(\.\*)?$")
IP_RX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

def alias_rx(names):
    parts = []
    for n in names:
        toks = [re.escape(t) for t in re.split(r"[\s\-_]+", str(n).strip()) if t]
        if toks:
            parts.append(r"[\s\-_]*".join(toks))
    return r"(?<![A-Za-z0-9])(?:" + "|".join(parts) + r")s?(?![A-Za-z0-9])"

class ConfigError(Exception):
    pass

LOCAL_FILE = "digest-config.local.yaml"

def resolve_to(value, cfg_path):
    """Return the real delivery address (or "" if it can't be found)."""
    value = str(value or "").strip()
    if not value.startswith("env:"):
        return value
    env = os.environ.get(value[4:].strip(), "").strip()
    if env:
        return env
    local = os.path.join(os.path.dirname(os.path.abspath(cfg_path)), LOCAL_FILE)
    if os.path.exists(local):
        try:
            return str(((yaml.safe_load(open(local)) or {}).get("delivery") or {}).get("to", "")).strip()
        except Exception:
            return ""
    return ""

def load(path, require_delivery=True):
    """require_delivery=False skips the delivery.to check (used by alerts/, which never emails)."""
    try:
        raw = open(path).read()
        cfg = yaml.safe_load(raw)
    except Exception as e:
        raise ConfigError([f"YAML could not be read: {e}"])
    errs = []
    if not isinstance(cfg, dict):
        raise ConfigError(["File is empty or not a YAML mapping"])
    for k in ("delivery", "rules", "vendors", "topics", "sources"):
        if k not in cfg:
            errs.append(f"Missing top-level block '{k}'")
    for line_no, line in enumerate(raw.splitlines(), 1):
        if IP_RX.search(line.split("#")[0]) and "http" not in line and "versions" not in line:
            errs.append(f"Line {line_no}: looks like an IP address - generic config only, remove it")
    if require_delivery and isinstance(cfg.get("delivery"), dict):
        spec = cfg["delivery"].get("to", "")
        cfg["delivery"]["to"] = resolve_to(spec, path)
        if not cfg["delivery"]["to"].count("@"):
            if str(spec).startswith("env:"):
                errs.append(f"delivery.to: set environment variable {str(spec)[4:]} or delivery.to in {LOCAL_FILE} next to the config")
            else:
                errs.append("delivery.to is not an email address")
    for r in ("in_use_min_cvss", "interest_min_cvss", "kev_min_cvss", "flag_min_cvss", "eol_warning_days"):
        v = (cfg.get("rules") or {}).get(r)
        if not isinstance(v, (int, float)):
            errs.append(f"rules.{r} must be a number")
    seen = set()
    for i, v in enumerate(cfg.get("vendors") or []):
        vn = v.get("vendor") if isinstance(v, dict) else None
        if not vn:
            errs.append(f"vendors[{i}] has no 'vendor' name"); continue
        if v.get("other_products", "ignore") not in OTHERS:
            errs.append(f"{vn}: other_products must be interest or ignore")
        if not isinstance(v.get("products", []), list):
            errs.append(f"{vn}: products must be a list"); continue
        for j, p in enumerate(v.get("products", [])):
            pn = p.get("name") if isinstance(p, dict) else None
            if not pn:
                errs.append(f"{vn}: product {j+1} has no name"); continue
            if (vn, pn) in seen:
                errs.append(f"{vn} / {pn}: listed twice")
            seen.add((vn, pn))
            if p.get("status") not in STATUSES:
                errs.append(f"{vn} / {pn}: status must be in_use or interest (got {p.get('status')!r})")
            vers = p.get("versions", [])
            if not isinstance(vers, list):
                errs.append(f"{vn} / {pn}: versions must be a list like [\"11.2.*\"]")
            else:
                for ver in vers:
                    if not VER_RX.match(str(ver)):
                        errs.append(f"{vn} / {pn}: version {ver!r} not understood (use 10.16.1060, R81.20 or 11.2.*)")
    if errs:
        raise ConfigError(errs)
    return Config(cfg)

class Config:
    def __init__(self, cfg):
        self.raw = cfg
        self.rules = cfg["rules"]
        self.vendors = []
        for v in cfg["vendors"]:
            vrx = re.compile(alias_rx([v["vendor"]] + v.get("also_known_as", [])), re.I)
            prods = []
            for p in v.get("products", []):
                prods.append(dict(p, vendor=v["vendor"],
                                  rx=re.compile(alias_rx([p["name"]] + p.get("also_known_as", [])), re.I)))
            self.vendors.append(dict(v, rx=vrx, prods=prods))

    def classify(self, vendor_text, product_text):
        """Return product dict (with vendor/status) or a catch-all, or None."""
        text = f"{vendor_text} {product_text}"
        for v in self.vendors:
            if not v["rx"].search(text):
                continue
            for p in v["prods"]:
                if p["rx"].search(product_text) or p["rx"].search(text):
                    return p
            if v.get("other_products") == "interest":
                return {"name": f"Other {v['vendor']} products", "vendor": v["vendor"], "status": "interest", "versions": []}
        return None

    def vendor_watched(self, vendor_text):
        """True if the text names a watched vendor (even one with other_products: ignore)."""
        return any(v["rx"].search(vendor_text or "") for v in self.vendors)

    def classify_record(self, rec):
        """Classify from a CVE JSON 5 record's affected list (used when KEV says "Multiple Products")."""
        for a in (rec or {}).get("containers", {}).get("cna", {}).get("affected", []):
            q = self.classify(a.get("vendor", ""), a.get("product", ""))
            if q and not q["name"].startswith("Other "):
                return q
        return None

    def min_cvss(self, status):
        return self.rules["in_use_min_cvss"] if status == "in_use" else self.rules["interest_min_cvss"]

    def watched(self):
        return [{"name": p["name"], "match": p["rx"].pattern, "versions": [str(x) for x in p.get("versions", [])]}
                for v in self.vendors for p in v["prods"] if p.get("versions")]

    def endoflife_ids(self):
        return {p["endoflife"]: f'{p["vendor"]} {p["name"]}' for v in self.vendors for p in v["prods"] if p.get("endoflife")}

if __name__ == "__main__":
    try:
        c = load(sys.argv[1])
    except ConfigError as e:
        print("CONFIG ERROR"); [print(" -", x) for x in e.args[0]]; sys.exit(2)
    n = sum(len(v["prods"]) for v in c.vendors)
    print(f"OK: {len(c.vendors)} vendors, {n} products, "
          f"{sum(1 for v in c.vendors for p in v['prods'] if p['status']=='in_use')} in_use, "
          f"versions watched: {[(w['name'], w['versions']) for w in c.watched()]}")
