"""Login session, access checks and request helpers."""
import html as htmllib
from functools import wraps

from flask import Response, jsonify, redirect, request, session

from gatekeeperz import tracing
from gatekeeperz.config import PUBLIC
from gatekeeperz.core.security import acl_nets, ip_allowed
from gatekeeperz.core.settings import get_setting


def logged_in():
    return bool(session.get("u")) and session.get("v") == get_setting("pw_ver")


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        ok = logged_in()
        tracing.mark("web.auth", "login_required", "logged in" if ok else "not logged in, refused")
        if ok:
            return fn(*a, **kw)
        if request.path.startswith("/api/"):
            return jsonify(error="login required"), 401
        return redirect("/login?next=" + request.path)
    return wrapper


OPEN_PATHS = {"/login", "/api/login", "/api/auth", "/style.css", "/common.js", "/tz.js"}
DENIED_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Permission Denied</title>
<style>
:root { --bg:#f3f5f9; --card:#ffffff; --text:#172033; --muted:#6a7488; --border:#e3e7ee; --bad:#d92d20; }
@media (prefers-color-scheme: dark) { :root { --bg:#0f131a; --card:#171c26; --text:#e8ebf2; --muted:#8c95a9; --border:#262d3b; --bad:#ff6b6b; color-scheme:dark; } }
* { box-sizing:border-box; }
body { margin:0; min-height:100vh; display:grid; place-items:center; padding:16px; background:var(--bg); color:var(--text);
  font-family:Inter, "Segoe UI", system-ui, -apple-system, Roboto, sans-serif; line-height:1.5; }
main { width:100%; max-width:440px; background:var(--card); border:1px solid var(--border); border-radius:16px; padding:32px 28px; text-align:center; }
.icon { width:56px; height:56px; margin:0 auto 14px; border-radius:50%; display:grid; place-items:center; font-size:28px; color:var(--bad);
  background:color-mix(in srgb, var(--bad) 14%, transparent); }
h1 { margin:0 0 6px; font-size:1.4rem; letter-spacing:-.01em; }
p { margin:0 0 14px; color:var(--muted); }
code { display:inline-block; padding:3px 10px; border-radius:8px; border:1px solid var(--border); font-size:.95rem; color:var(--text); }
small { color:var(--muted); }
</style></head>
<body><main>
<div class="icon" aria-hidden="true">&#9940;</div>
<h1>Permission Denied</h1>
<p>Your IP address is not allowed to view this page.</p>
<p><code>__IP__</code></p>
<small>Error 403. If you need access, ask the administrator to add your address to the access list.</small>
</main></body></html>"""


def ip_gate():
    nets = acl_nets()
    if nets and not ip_allowed(request.remote_addr, nets):
        if request.path.startswith(("/api/", "/export/")):
            return jsonify(error="Permission denied: your IP address is not allowed"), 403
        resp = Response(DENIED_PAGE.replace("__IP__", htmllib.escape(str(request.remote_addr))), 403, mimetype="text/html")
        resp.headers["Cache-Control"] = "no-store"
        return resp


def gate():
    if PUBLIC or request.path in OPEN_PATHS or logged_in():
        return None
    if request.path.startswith("/api/") or request.path.startswith("/export/"):
        return jsonify(error="login required"), 401
    return redirect("/login?next=" + request.path)


def json_body():
    """POST bodies must be JSON: a cross-site HTML form cannot send that."""
    if not request.is_json:
        return None
    return request.get_json(silent=True) or {}
