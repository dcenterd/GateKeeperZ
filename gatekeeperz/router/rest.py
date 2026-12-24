"""RouterOS REST API client (optional login)."""
import base64
import json
import urllib.request

from gatekeeperz.config import BASE_URL, REST_PASS, REST_USER

_AUTH = "Basic " + base64.b64encode(f"{REST_USER}:{REST_PASS}".encode()).decode()


def rest_get(path):
    req = urllib.request.Request(f"{BASE_URL}/rest/{path}", headers={"Authorization": _AUTH})
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.load(resp)
