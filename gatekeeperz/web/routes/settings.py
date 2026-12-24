"""Settings and Telegram test endpoints."""
import json
import re
from datetime import date

from flask import Blueprint, jsonify, request

from gatekeeperz.core.cache import clear_cache
from gatekeeperz.core.security import ip_allowed, parse_acl
from gatekeeperz.core.settings import HOST_RE, SCHEMA, TIME_RE, cfg_all, get_setting, read_servers, set_settings
from gatekeeperz.core.timezone import apply_display_tz
from gatekeeperz.notifications.period_report import build_period_report
from gatekeeperz.notifications.report import build_report
from gatekeeperz.notifications.telegram import tg_send
from gatekeeperz.notifications.template import RESOLVED, message
from gatekeeperz.web.auth import json_body, login_required

bp = Blueprint("settings", __name__)


def _settings_view():
    c = cfg_all()
    token_set = bool(c.pop("tg_token"))
    return {**c, "tg_token_set": token_set, "user": get_setting("admin_user"),
            "default_password": get_setting("pw_default") == "1"}


@bp.route("/api/settings", methods=["GET", "POST"])
@login_required
def api_settings():
    if request.method == "POST":
        body = json_body()
        if body is None:
            return jsonify(error="JSON body required"), 415
        updates = {}
        for k, v in body.items():
            if k not in SCHEMA:
                continue
            typ, _, *rng = SCHEMA[k]
            try:
                if k == "tg_token":
                    if v:
                        updates[k] = str(v).strip()
                    elif body.get("tg_token_clear"):
                        updates[k] = ""
                    continue
                if typ == "bool":
                    updates[k] = "1" if v in (True, 1, "1", "true") else "0"
                elif typ in ("int", "float"):
                    n = float(v if v not in ("", None) else SCHEMA[k][1])
                    if not rng[0] <= n <= rng[1]:
                        raise ValueError
                    updates[k] = str(int(n) if typ == "int" else n)
                elif typ == "time":
                    if not TIME_RE.match(str(v)):
                        raise ValueError
                    updates[k] = str(v)
                elif typ == "acl":
                    nets = parse_acl(str(v or ""))
                    if nets and not ip_allowed(request.remote_addr, nets):
                        return jsonify(error=f"Your own address ({request.remote_addr}) is not in the list; saving would lock you out"), 400
                    updates[k] = ", ".join(x for x in re.split(r"[,\s;]+", str(v or "")) if x)[:2000]
                elif typ == "servers":
                    try:
                        updates[k] = json.dumps(read_servers(v))
                    except ValueError as exc:
                        return jsonify(error=f"Speed test servers: {exc}"), 400
                elif typ == "choice":
                    if v not in rng:
                        raise ValueError
                    updates[k] = v
                elif typ == "tz":
                    v = str(v or "server").strip()
                    if v not in ("server", "browser"):
                        from zoneinfo import ZoneInfo
                        ZoneInfo(v)               # raises on an unknown zone
                    updates[k] = v
                elif typ == "host":
                    parts = [h.strip() for h in re.split(r"[,\s;]+", str(v or "")) if h.strip()]
                    if ((len(parts) > 1 and k not in ("ping_net", "dns_servers", "dns_name"))
                            or len(parts) > (20 if k == "dns_name" else 8) or not all(HOST_RE.match(h) for h in parts)):
                        raise ValueError
                    updates[k] = ", ".join(parts)
                else:
                    updates[k] = str(v or "").strip()[:200]
            except (TypeError, ValueError, KeyError, OSError):
                return jsonify(error=f"Invalid value for {k}"), 400
        set_settings(updates)
        if "display_tz" in updates:
            apply_display_tz()
        clear_cache()
    return jsonify(_settings_view())


@bp.route("/api/telegram/test", methods=["POST"])
@login_required
def telegram_test():
    body = json_body() or {}
    c = cfg_all()
    token, chat = (body.get("tg_token") or c["tg_token"]), (body.get("tg_chat") or c["tg_chat"])
    if not token or not chat:
        return jsonify(error="Enter the bot token and chat ID first"), 400
    ok, err = tg_send(message(RESOLVED, "Telegram is connected", "GateKeeperZ", note="Alerts and the daily report will arrive here."),
                      token, chat)
    return (jsonify(ok=True) if ok else (jsonify(error=err or "Telegram refused the message"), 400))


@bp.route("/api/telegram/report", methods=["POST"])
@login_required
def telegram_report_now():
    c = cfg_all()
    if not c["tg_token"] or not c["tg_chat"]:
        return jsonify(error="Set the Telegram bot token and chat ID first"), 400
    kind = (json_body() or {}).get("kind", "day")
    if kind not in ("day", "week", "month"):
        return jsonify(error="kind must be day, week or month"), 400
    ok, err = tg_send(build_report(date.today()) if kind == "day" else build_period_report(kind), c["tg_token"], c["tg_chat"])
    return (jsonify(ok=True) if ok else (jsonify(error=err), 400))
