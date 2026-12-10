"""Post one message to a Slack incoming webhook read from an environment variable.
The webhook URL is never printed, logged or put in an error message."""
import json, os, urllib.error, urllib.request

UA = {"User-Agent": "network-tools-alert-check"}

def has_hook(env_name):
    return bool(os.environ.get(env_name, "").strip())

def post(text, env_name="SLACK_WEBHOOK_URL"):
    url = os.environ.get(env_name, "").strip()
    if not url:
        raise RuntimeError(f"{env_name} is not set")
    if not url.startswith("https://hooks.slack.com/"):
        raise RuntimeError(f"{env_name} does not look like a Slack incoming webhook")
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
