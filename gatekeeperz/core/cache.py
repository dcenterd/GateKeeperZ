"""Short in-memory response cache for the JSON endpoints."""
import time
from functools import wraps

from flask import current_app, request

from gatekeeperz import tracing

_cache = {}


def cached(ttl):
    """Cache a GET endpoint's JSON for `ttl` seconds (keyed by the full URL)."""
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            key = request.full_path
            hit = _cache.get(key)
            now = time.time()
            if hit and now - hit[0] < ttl:
                tracing.mark("core.cache", "cached", "answered from memory")
                return current_app.response_class(hit[1], mimetype="application/json")
            tracing.mark("core.cache", "cached", "nothing fresh in memory")
            resp = fn(*a, **kw)
            if len(_cache) > 200:
                _cache.clear()
            if not isinstance(resp, tuple):          # (response, status) = error: don't cache
                _cache[key] = (now, resp.get_data())
            return resp
        return wrapper
    return deco


def clear_cache():
    """Forget every cached response (call it after a change the pages must show at once)."""
    _cache.clear()
