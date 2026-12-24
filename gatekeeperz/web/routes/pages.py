"""HTML pages, scripts and styles."""
import json

from flask import Blueprint, Response, send_from_directory

from gatekeeperz.config import STATIC_DIR
from gatekeeperz.core.settings import get_setting
from gatekeeperz.core.timezone import boot_tz_name
from gatekeeperz.web.auth import login_required

bp = Blueprint("pages", __name__)


@bp.route("/login")
def login_page():
    return send_from_directory(STATIC_DIR, "login.html")


@bp.route("/settings")
@login_required
def settings_page():
    return send_from_directory(STATIC_DIR, "settings.html")


@bp.route("/common.js")
def common_js():
    return send_from_directory(STATIC_DIR, "common.js")


@bp.route("/chart-hover.js")
def chart_hover_js():
    return send_from_directory(STATIC_DIR, "chart-hover.js")


@bp.route("/app-logos.js")
def app_logos_js():
    return send_from_directory(STATIC_DIR, "app-logos.js")


def server_tz_name():
    return boot_tz_name()


@bp.route("/tz.js")
def tz_js():
    body = f'window.SERVER_TZ = {json.dumps(server_tz_name())};\nwindow.CONFIG_TZ = {json.dumps(get_setting("display_tz", "server") or "server")};\n' + (STATIC_DIR / "tz.js").read_text()
    return Response(body, mimetype="application/javascript", headers={"Cache-Control": "no-store"})


@bp.route("/")
def index():
    return send_from_directory(STATIC_DIR, "index.html")


@bp.route("/style.css")
def stylesheet():
    return send_from_directory(STATIC_DIR, "style.css")


@bp.route("/devices")
def devices_page():
    return send_from_directory(STATIC_DIR, "devices.html")


@bp.route("/history")
def history_page():
    return send_from_directory(STATIC_DIR, "history.html")


@bp.route("/database")
@login_required
def database_page():
    return send_from_directory(STATIC_DIR, "database.html")
