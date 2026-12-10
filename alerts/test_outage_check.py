"""Offline test of outage_check.py with made-up feeds (no network, no Slack).
Run: python3 -I alerts/test_outage_check.py"""
import os, sys, datetime as dt, html
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import outage_check as m
cfg = m.config_lib.load(os.path.join(os.path.dirname(HERE), 'digest', 'digest-config.yaml'), require_delivery=False)
feeds = cfg.raw["sources"]["outages"]["status_feeds"]
now = dt.datetime(2026,12,10,8,0,tzinfo=dt.timezone.utc)
def rfc(h): return (now-dt.timedelta(hours=h)).strftime("%a, %d %b %Y %H:%M:%S +0000")
def iso(h): return (now-dt.timedelta(hours=h)).isoformat()
def rss(items): return ("<rss><channel><title>x</title>"+"".join(f"<item><title>{html.escape(t)}</title><guid>{g}</guid><link>{l}</link><pubDate>{d}</pubDate><description>{html.escape(b)}</description></item>" for t,g,l,d,b in items)+"</channel></rss>").encode()
def atom(es): return ('<feed xmlns="http://www.w3.org/2005/Atom">'+"".join(f'<entry><title>{html.escape(t)}</title><id>{i}</id><link href="{l}"/><updated>{d}</updated><content type="html">{html.escape(b)}</content></entry>' for t,i,l,d,b in es)+"</feed>").encode()
def scenario(stage):
    aws = [("Service disruption: Increased Error Rates","https://status.aws.amazon.com/#multipleservices-me-central-1_1789468030","https://status.aws.amazon.com/",rfc(2),"Disruption in me-central-1"),
           ("Service degradation: Increased API Error Rates","https://status.aws.amazon.com/#ec2-ap-southeast-2_1800000000","https://status.aws.amazon.com/",rfc(1),"We are investigating increased API error rates in the Asia Pacific (Sydney) Region.")]
    if stage==2: aws.append(("Service is operating normally: [RESOLVED] Increased API Error Rates","https://status.aws.amazon.com/#ec2-ap-southeast-2_1800003000","https://status.aws.amazon.com/",rfc(0.2),"Resolved."))
    gcp = [("RESOLVED: Multiple services were experiencing issues in the europe-west2 region.","tag:x,2026:feed:OLD.1","https://status.cloud.google.com/incidents/OLD",iso(500),"Affected locations: London (europe-west2)"),
           ("UPDATE: Cloud Interconnect issues in multiple regions" if stage==1 else "RESOLVED: Cloud Interconnect issues in multiple regions","tag:x,2026:feed:NEW.2","https://status.cloud.google.com/incidents/NEW",iso(0.5 if stage==1 else 0.1),"<p>Affected locations: Global</p>")]
    cf = [("ICN (Seoul) on 2026-12-16","tag:cf,2005:Incident/m1","https://www.cloudflarestatus.com/incidents/m1",iso(1),"<p><strong>Scheduled</strong> - We will be performing scheduled maintenance in ICN (Seoul)</p>"),
          ("SYD (Sydney) on 2026-12-11","tag:cf,2005:Incident/m2","https://www.cloudflarestatus.com/incidents/m2",iso(1),"<p><strong>Scheduled</strong> - We will be performing scheduled maintenance in SYD (Sydney)</p>"),
          ("Dashboard login errors","tag:cf,2005:Incident/i1","https://www.cloudflarestatus.com/incidents/i1",iso(1),"<p><strong>Investigating</strong> - Some users see errors</p>"),
          ("Network performance issues in Sydney","tag:cf,2005:Incident/i2","https://www.cloudflarestatus.com/incidents/i2",iso(0.5),"<p><strong>Investigating</strong> - degraded performance</p>")]
    claude = [("Some users unable to make purchases in the Claude iOS app","https://status.claude.com/incidents/9hy","https://status.claude.com/incidents/9hy",rfc(30),"<p><strong>Resolved</strong> - fixed</p>"),
              ("Elevated errors on Claude Opus","https://status.claude.com/incidents/new1","https://status.claude.com/incidents/new1",rfc(0.5 if stage==1 else 0.1),"<p><strong>Investigating</strong> - looking</p>" if stage==1 else "<p><strong>Resolved</strong> - done</p><p><strong>Investigating</strong> - looking</p>")]
    az = [("Azure Front Door - Multiple regions - Mitigated","az1","https://azure.status.microsoft/en-us/status/",rfc(0.5),"Starting at 07:00 UTC customers using Azure Front Door may experience...")] if stage==1 else []
    m365 = [("Microsoft Admin Center","c07","https://status.cloud.microsoft/",rfc(1),"<div>This site is updated when service issues are preventing tenant administrators</div>")]
    data = {"AWS": rss(aws), "Azure": rss(az), "Google Cloud": atom(gcp), "Microsoft 365": rss(m365), "Cloudflare": atom(cf), "Claude": rss(claude)}
    byurl = {(f.get("rss") or f.get("atom")): data.get(f["name"], rss([])) for f in feeds}
    return lambda u: byurl[u]
st = {"open": {}, "done": {}}
runs = []
for stage in (1, 2, 2):
    lines, st, err = m.check(cfg, st, now, feeds, scenario(stage))
    assert not err, err
    runs.append(lines)
    print(f"--- run {stage}"); print("\n".join(lines) or "(nothing)")
assert len(runs[0]) == 5 and all(l.startswith("🌐") for l in runs[0])        # AWS AU, Azure, GCP global, CF Sydney, Claude
assert not any("me-central-1" in l or "Dashboard" in l or "Seoul" in l or "SYD (Sydney)" in l for l in runs[0])
assert len(runs[1]) == 4 and all(l.startswith("✅") for l in runs[1])
assert runs[2] == []                                                            # no repeats
assert list(st["open"]) == ["Cloudflare|https://www.cloudflarestatus.com/incidents/i2"]
print("ALL TESTS PASSED")
