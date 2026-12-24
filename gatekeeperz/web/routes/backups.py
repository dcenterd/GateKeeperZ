"""Backup endpoints."""
from flask import Blueprint, jsonify, send_from_directory

from gatekeeperz.config import BACKUP_DIR
from gatekeeperz.services.backup import (
    BACKUP_LOCK, BACKUP_RE, FULL_RE, JOB, list_backups, make_backup, make_full_backup, start_backup_job)
from gatekeeperz.web.auth import json_body, login_required

bp = Blueprint("backups", __name__)


@bp.route("/api/backups")
@login_required
def api_backups():
    return jsonify(dir=str(BACKUP_DIR), files=list_backups())


@bp.route("/api/backups/run", methods=["POST"])
@login_required
def api_backups_run():
    """Starts a database backup in the background ("Back up now" makes a new dated copy each time); poll
    /api/backups/full/status for progress."""
    if json_body() is None:
        return jsonify(error="JSON body required"), 415
    if not start_backup_job(lambda progress: make_backup("manual", progress=progress)):
        return jsonify(error="A backup is already running"), 409
    return jsonify(ok=True)


@bp.route("/api/backups/full", methods=["POST"])
@login_required
def api_backups_full():
    """Starts a full backup in the background; poll /api/backups/full/status for progress."""
    if json_body() is None:
        return jsonify(error="JSON body required"), 415
    if not start_backup_job(make_full_backup):
        return jsonify(error="A full backup is already running"), 409
    return jsonify(ok=True)


@bp.route("/api/backups/full/status")
@login_required
def api_backups_full_status():
    st = dict(JOB)
    st["pct"] = round(st["done"] * 100 / max(st["total"], 1)) if st["running"] or st["name"] else 0
    return jsonify(st)


@bp.route("/api/backups/delete", methods=["POST"])
@login_required
def api_backups_delete():
    body = json_body()
    names = body.get("names") if isinstance(body, dict) else None
    if not isinstance(names, list) or not names or len(names) > 500 or not all(isinstance(n, str) for n in names):
        return jsonify(error="names list required"), 400
    deleted, failed = [], []
    with BACKUP_LOCK:
        for n in set(names):
            f = BACKUP_DIR / n
            if (BACKUP_RE.match(n) or FULL_RE.match(n)) and f.is_file():
                try:
                    f.unlink()
                    deleted.append(n)
                    continue
                except OSError:
                    pass
            failed.append(n)
    return jsonify(ok=not failed, deleted=deleted, failed=failed)


@bp.route("/api/backups/<name>")
@login_required
def api_backup_download(name):
    if not (BACKUP_RE.match(name) or FULL_RE.match(name)) or not (BACKUP_DIR / name).is_file():
        return jsonify(error="not found"), 404
    return send_from_directory(BACKUP_DIR, name, as_attachment=True)
