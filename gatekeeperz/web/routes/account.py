"""Login, logout and the admin account."""
import time

from flask import Blueprint, jsonify, request, session

from gatekeeperz.config import PUBLIC
from gatekeeperz.core.security import check_pw, hash_pw
from gatekeeperz.core.settings import get_setting, set_setting
from gatekeeperz.web.auth import json_body, logged_in, login_required

bp = Blueprint("account", __name__)


_fails = {}          # ip -> (failed attempts, first failure time)


@bp.route("/api/auth")
def auth_status():
    ok = logged_in()
    return jsonify(logged_in=ok, user=session.get("u") if ok else None,
                   default_password=get_setting("pw_default") == "1", public=PUBLIC)


@bp.route("/api/login", methods=["POST"])
def api_login():
    body = json_body()
    if body is None:
        return jsonify(error="JSON body required"), 415
    ip, now = request.remote_addr, time.time()
    n, first = _fails.get(ip, (0, now))
    if now - first > 300:
        n, first = 0, now
    if n >= 5:
        return jsonify(error="Too many attempts. Try again in a few minutes."), 429
    pw_ok = check_pw(str(body.get("password", "")), get_setting("admin_hash", ""))
    if pw_ok and str(body.get("user", "")) == get_setting("admin_user"):
        _fails.pop(ip, None)
        session.clear()
        session["u"] = get_setting("admin_user")
        session["v"] = get_setting("pw_ver")
        session.permanent = True
        return jsonify(ok=True)
    _fails[ip] = (n + 1, first)
    return jsonify(error="Wrong user name or password"), 401


@bp.route("/api/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify(ok=True)


@bp.route("/api/account", methods=["POST"])
@login_required
def api_account():
    body = json_body()
    if body is None:
        return jsonify(error="JSON body required"), 415
    if not check_pw(str(body.get("current_password", "")), get_setting("admin_hash", "")):
        return jsonify(error="Current password is wrong"), 403
    user = str(body.get("user") or get_setting("admin_user")).strip()
    new_pw = str(body.get("new_password") or "")
    if not user or len(user) > 40:
        return jsonify(error="User name must be 1-40 characters"), 400
    if new_pw:
        if len(new_pw) < 6:
            return jsonify(error="New password must be at least 6 characters"), 400
        if new_pw == "admin":
            return jsonify(error="Choose a password other than the default"), 400
        set_setting("admin_hash", hash_pw(new_pw))
        set_setting("pw_default", "0")
    elif get_setting("pw_default") == "1":
        return jsonify(error="Enter a new password"), 400
    set_setting("admin_user", user)
    set_setting("pw_ver", int(get_setting("pw_ver", 1)) + 1)       # logs out every other session
    session["u"], session["v"] = user, get_setting("pw_ver")
    return jsonify(ok=True)
