"""System map: the page that shows the program's modules, their connections and their calls."""
from flask import Blueprint, jsonify, send_from_directory

from gatekeeperz import tracing
from gatekeeperz.config import STATIC_DIR, TRACE
from gatekeeperz.services.code_map import code_map, read_code
from gatekeeperz.web.auth import login_required
from gatekeeperz.web.params import int_arg

bp = Blueprint("system_map", __name__)


@bp.route("/map")
@login_required
def map_page():
    return send_from_directory(STATIC_DIR, "map.html")


@bp.route("/api/map")
@login_required
def api_map():
    return jsonify(recording=TRACE, **code_map(tracing.wrapped(), "web.routes.system_map"))


@bp.route("/api/map/live")
@login_required
def api_map_live():
    """What changed after revision ?since= (0 = everything kept)."""
    return jsonify(tracing.live(max(0, int_arg("since", 0))))


@bp.route("/api/map/trace/<int:trace_id>")
@login_required
def api_map_trace(trace_id):
    t = tracing.trace(trace_id)
    return jsonify(t) if t else (jsonify(error="This trace is no longer kept"), 404)


@bp.route("/api/map/module/<name>")
@login_required
def api_map_module(name):
    if name not in read_code()[0] and not name.startswith("ext."):
        return jsonify(error="unknown module"), 404
    return jsonify(calls=tracing.recent(name))
