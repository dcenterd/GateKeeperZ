"""Builds the Flask application. Creating it starts no threads and opens no network connections."""
from datetime import timedelta

from flask import Flask, jsonify

from gatekeeperz import tracing
from gatekeeperz.config import TRACE, WEB_HTTPS
from gatekeeperz.core.schema import init_db, init_nf_db
from gatekeeperz.core.settings import get_setting
from gatekeeperz.web.auth import gate, ip_gate
from gatekeeperz.web.params import BadParameter
from gatekeeperz.web.routes import (
    account, backups, database, devices, history, interfaces, monitoring, netflow, pages, settings, speedtest, system_map, wan)

ROUTES = (pages, account, settings, wan, devices, history, monitoring, interfaces, netflow, backups, database, speedtest, system_map)


def create_app():
    if TRACE:
        tracing.install()                    # first, so that everything below already uses the recorded functions
    init_db()
    init_nf_db()
    app = Flask("gatekeeperz", static_folder=None)
    app.secret_key = get_setting("secret_key")
    app.config.update(SESSION_COOKIE_NAME="mtmonitor_session", SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SECURE=WEB_HTTPS,
                      PERMANENT_SESSION_LIFETIME=timedelta(days=14))
    tracing.attach(app, "system_map")
    app.before_request(ip_gate)              # the IP access list comes first, then the login check
    app.before_request(gate)
    app.register_error_handler(BadParameter, lambda exc: (jsonify(error="bad parameters"), 400))
    for module in ROUTES:
        app.register_blueprint(module.bp)
    tracing.attach_views(app, "system_map")
    return app
