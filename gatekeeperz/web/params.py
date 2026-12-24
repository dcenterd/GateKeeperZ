"""Query parameter helpers."""
from flask import request


class BadParameter(ValueError):
    """A query parameter that is not a number (answered with 400 by the app)."""


def int_arg(name, default):
    try:
        return int(request.args.get(name, default))
    except ValueError:
        raise BadParameter(name) from None


def requested_view():
    v = request.args.get("view", "week")
    return v if v in ("week", "last", "rolling") else "week"
