"""Records which module calls which, for the System map page (/map).

How it works: every module here gets its helpers with `from gatekeeperz.x import y`. install() replaces each such name,
in the importing module only, with a small wrapper that notes "A called B.y", runs the original once, and notes how long
it took and whether it failed. Calls inside one module stay untouched, except the few listed in OWN.

Kept: module and function names, times, and for a failure the exception's class and where it was raised.
Never kept: arguments, results, exception messages, addresses or query strings, as they can hold passwords and tokens.
Everything is in memory with fixed limits, and is gone after a restart. A fault in here never reaches the program.

Rules for new code: a background loop calls tracing.cycle() at the top of each round, and a thread started for a piece
of work gets target=tracing.carry(fn), so that its calls appear under the work that started it.
"""
import functools
import ssl
import sys
import threading
import time
from collections import OrderedDict, deque

PACKAGE = "gatekeeperz."
MAX_SPANS = 150            # lines kept per trace; further calls are only counted
MAX_TOTAL_SPANS = 12000    # over all kept traces
KEEP = {"worker": 12, "request": 6, "start": 1, "other": 6}      # traces kept per worker / per address
RECENT = 10                # last calls kept per module
FOLD_AFTER = 3             # from the 4th time on, the same call under the same parent is added to the earlier line

# Calls inside one module that are worth seeing as well: (module, function)
OWN = (("notifications.telegram", "tg_send"), ("monitors.dns", "dns_check"), ("monitors.dns", "dns_router_read"),
       ("monitors.latency", "ping_multi"), ("monitors.latency", "ping_once"), ("services.backup", "make_backup"),
       ("netflow.owners", "refresh_owner_list"), ("netflow.collector", "_nf_flush"), ("netflow.names", "nf_dns_cache"),
       ("netflow.names", "nf_reverse_dns"), ("netflow.names", "_rdns"), ("services.wan_ip", "_fetch_ip"),
       ("notifications.alerts", "check_alerts"), ("monitors.speedtest", "speed_test"), ("monitors.speedtest", "measure"),
       ("monitors.speedtest", "probe"), ("monitors.speedtest", "connect_time"), ("monitors.routeros", "latest_version"))
# Functions that themselves talk to something outside the program: (module, function) -> node on the map
OUTSIDE = {("router.snmp", "snmp_get"): "ext.snmp", ("router.snmp", "snmp_walk"): "ext.snmp", ("router.rest", "rest_get"): "ext.rest",
           ("monitors.dns", "dns_check"): "ext.dns", ("monitors.latency", "ping_once"): "ext.ping",
           ("services.wan_ip", "_fetch_ip"): "ext.lookup", ("netflow.names", "_rdns"): "ext.rdns",
           ("monitors.speedtest", "probe"): "ext.speed", ("monitors.speedtest", "connect_time"): "ext.speed",
           ("monitors.speedtest", "measure"): "ext.speed", ("monitors.routeros", "latest_version"): "ext.updates",
           ("notifications.telegram", "tg_send"): "ext.telegram", ("notifications.telegram", "TgConn.call"): "ext.telegram",
           ("core.database", "db"): "ext.usage_db", ("core.database", "vacuum"): "ext.usage_db", ("core.database", "nf_db"): "ext.netflow_db"}
# Functions that report a failure in their result instead of raising it
FAILED_RESULT = {("monitors.speedtest", "speed_test"): lambda r: bool(r["error"]), ("notifications.telegram", "tg_send"): lambda r: not r[0], ("notifications.telegram", "TgConn.call"): lambda r: r[0] != 200}
# Tiny helpers called once per row of a long list: recording each call would slow the page down
PER_ROW = {("netflow.names", "site_label"), ("netflow.names", "service_label"), ("netflow.names", "app_label"), ("netflow.owners", "asn_owner")}
NOT_A_FAULT = {"BadParameter", "HTTPException"}      # answers to a bad request, not a broken module

_lock = threading.Lock()
_here = threading.local()          # .trace, .span: what this thread is doing; .worker: (module, function); .mute
_rev = 0
_next_id = 0
_total_spans = 0
_traces = OrderedDict()            # id -> Trace, oldest first
_by_source = {}                    # source -> deque of trace ids
_edges = {}                        # (caller, callee) -> Stat
_modules = {}                      # module -> Stat
_wrapped = {}                      # (caller, callee) -> set of traced names
_state = {"on": False, "since": None, "faults": 0}


class Stat:
    __slots__ = ("calls", "errors", "busy", "last", "failed", "rev", "recent")

    def __init__(self):
        self.calls = self.errors = self.busy = self.rev = 0
        self.last = 0.0
        self.failed = None                             # details of the failure when the latest call failed
        self.recent = deque(maxlen=RECENT)


class Trace:
    __slots__ = ("id", "kind", "source", "caller", "module", "time", "start", "end", "spans", "roots", "calls", "more", "busy", "error", "status", "rev", "closed")


class Span:
    __slots__ = ("index", "up", "caller", "by", "module", "name", "start", "ms", "calls", "errors", "busy", "error", "note", "kids", "last_kid")


def _fault():
    """Tracing itself went wrong: count it, say so once, carry on."""
    _state["faults"] += 1
    if _state["faults"] == 1:
        print("Tracing error (the program itself is not affected):", sys.exc_info()[0].__name__)


def _short(module_name):
    return module_name[len(PACKAGE):] if module_name.startswith(PACKAGE) else module_name


def _stat(table, key):
    s = table.get(key)
    if s is None:
        s = table[key] = Stat()
    return s


def _touch():
    global _rev
    _rev += 1
    return _rev


def _new_trace(kind, source, caller, module):
    """Call with the lock held."""
    global _next_id, _total_spans
    _next_id += 1
    t = Trace()
    t.id, t.kind, t.source, t.caller, t.module = _next_id, kind, source, caller, module
    t.time, t.start = time.time(), time.perf_counter()
    t.end, t.spans, t.roots, t.calls, t.more, t.busy = t.start, [], [{}, None], 0, 0, 0
    t.error = t.status = None
    t.closed = kind != "request"
    t.rev = _touch()
    _traces[t.id] = t
    ids = _by_source.setdefault(source, deque())
    ids.append(t.id)
    old = [ids.popleft()] if len(ids) > KEEP[kind] else []
    for i in old:
        gone = _traces.pop(i, None)
        _total_spans -= len(gone.spans) if gone else 0
    while _total_spans > MAX_TOTAL_SPANS and len(_traces) > 1:
        i, gone = _traces.popitem(last=False)
        _total_spans -= len(gone.spans)
        if i in _by_source.get(gone.source, ()):
            _by_source[gone.source].remove(i)
    if caller:
        for s in (_stat(_edges, (caller, module)), _stat(_modules, module)):
            s.calls, s.last, s.rev = s.calls + 1, t.time, t.rev
        s = _stat(_modules, caller)
        s.last, s.rev = t.time, t.rev
    return t


def _enter(caller, module, name, depth=2, inside=True):
    """Note the start of a call. Returns what _leave needs, or None when nothing is recorded."""
    global _total_spans
    try:
        if getattr(_here, "mute", False):
            return None
        frame = sys._getframe(depth)
        while frame.f_code.co_name[0] == "<" and frame.f_back and frame.f_back.f_globals is frame.f_globals:
            frame = frame.f_back                       # a comprehension or lambda: name the function around it
        by = frame.f_code.co_name
        with _lock:
            trace, parent = getattr(_here, "trace", None), getattr(_here, "span", None)
            if trace is None:
                worker = getattr(_here, "worker", None)
                trace = _new_trace("worker", worker[1], "workers", worker[0]) if worker else _new_trace("other", f"{caller}.{by}", None, caller)
                _here.trace = trace
            key = (caller, module, name)
            kids, last = (parent.kids, parent.last_kid) if parent else trace.roots
            seen = kids.get(key)                       # [span, times]
            now = time.perf_counter()
            if seen and (seen[1] >= FOLD_AFTER or (last is seen[0] and not last.busy)):
                span = seen[0]
                span.calls += 1
            elif len(trace.spans) >= MAX_SPANS:
                span = None
                trace.more += 1
            else:
                span = Span()
                span.index, span.up = len(trace.spans), parent.index if parent else -1
                span.caller, span.by, span.module, span.name = caller, by, module, name
                span.start, span.ms, span.calls, span.errors, span.busy = (now - trace.start) * 1000, 0.0, 1, 0, 0
                span.error = span.note = span.last_kid = None
                span.kids = {}
                trace.spans.append(span)
                _total_spans += trace.id in _traces    # it may have been dropped while still running
                kids[key] = [span, seen[1] + 1 if seen else 1]
            if span:
                span.busy += 1
                if parent:
                    parent.last_kid = span
                else:
                    trace.roots[1] = span
            trace.calls += 1
            trace.busy += 1
            trace.rev = rev = _touch()
            wall = time.time()
            out = OUTSIDE.get((module, name))
            stats = [_stat(_edges, (caller, module)), _stat(_modules, module)]
            if out:
                stats += [_stat(_edges, (module, out)), _stat(_modules, out)]
            for s in stats:
                s.calls, s.busy, s.last, s.rev = s.calls + 1, s.busy + 1, wall, rev
            c = _stat(_modules, caller)                # the caller is at work too
            c.last, c.rev = wall, rev
        token = (trace, span, parent, now, stats, caller, by, module, name, wall)
        if inside and span:
            _here.span = span
        return token
    except Exception:
        _fault()
        return None


def _where(exc):
    """The innermost frame of this program in the exception's traceback, as (module, line)."""
    at, tb = ("", 0), exc.__traceback__
    while tb:
        name = tb.tb_frame.f_globals.get("__name__", "")
        if name.startswith(PACKAGE) and name != __name__:
            at = (_short(name), tb.tb_lineno)
        tb = tb.tb_next
    return at


def _leave(token, error=None, inside=True):
    """Note the end of a call. `error` = None or {"type", "module", "line"}."""
    if token is None:
        return
    try:
        trace, span, parent, began, stats, caller, by, module, name, wall = token
        if inside and span:
            _here.span = parent
        now = time.perf_counter()
        ms = (now - began) * 1000
        with _lock:
            rev = _touch()
            trace.busy -= 1
            trace.end, trace.rev = now, rev
            if span:
                span.ms += ms
                span.busy -= 1
                if error:
                    span.errors += 1
                    span.error = error
            if error and trace.error is None:
                trace.error = error
            for s in stats:
                s.busy, s.last, s.rev, s.failed = s.busy - 1, time.time(), rev, error
                s.errors += error is not None
            stats[1].recent.append((wall, caller, by, name, ms, error, trace.id))
    except Exception:
        _fault()


def _error_of(exc):
    try:
        if not isinstance(exc, Exception) or NOT_A_FAULT & {c.__name__ for c in type(exc).__mro__}:
            return None
        module, line = _where(exc)
        return {"type": type(exc).__name__, "module": module, "line": line}
    except Exception:
        _fault()
        return None


def _result_error(module, name, result):
    check = FAILED_RESULT.get((module, name))
    try:
        return {"type": "Not accepted", "module": module, "line": 0} if check and check(result) else None
    except Exception:
        _fault()
        return None


def _wrap(fn, caller, module, name, blame=None):
    """`fn` with its calls recorded. The original runs exactly once, outside every try that belongs to tracing.
    `blame`: the module a failure belongs to, when that is not where the exception was raised."""
    @functools.wraps(fn)
    def traced(*args, **kwargs):
        token = _enter(caller, module, name)
        try:
            result = fn(*args, **kwargs)
        except BaseException as exc:
            error = _error_of(exc)
            _leave(token, {**error, "module": blame, "line": 0} if error and blame else error)
            raise
        _leave(token, _result_error(module, name, result))
        return result
    traced._traced = caller
    return traced


class _Connection:
    """A `with db() as con:` block. It lasts as long as the connection is open; what the block calls meanwhile is not
    called by the database, so it is not listed under it. Only a database error counts as a failure of the database."""

    def __init__(self, inner, caller, module, name):
        self.inner, self.at = inner, (caller, module, name)

    def __enter__(self):
        self.token = _enter(*self.at, inside=False)
        try:
            return self.inner.__enter__()
        except BaseException as exc:
            _leave(self.token, _error_of(exc), inside=False)
            raise

    def __exit__(self, kind, exc, tb):
        try:
            swallow = self.inner.__exit__(kind, exc, tb)
        except BaseException as err:
            _leave(self.token, _error_of(err) if type(err).__module__ == "sqlite3" else None, inside=False)
            raise
        _leave(self.token, _error_of(exc) if exc and type(exc).__module__ == "sqlite3" else None, inside=False)
        return swallow


def _wrap_connection(fn, caller, module, name):
    @functools.wraps(fn)
    def traced(*args, **kwargs):
        return _Connection(fn(*args, **kwargs), caller, module, name)
    traced._traced = caller
    return traced


def _wrap_method(cls, method, module):
    fn, name = getattr(cls, method), f"{cls.__name__}.{method}"
    if getattr(fn, "_traced", False):
        return

    @functools.wraps(fn)
    def traced(*args, **kwargs):
        token = _enter(_short(sys._getframe(1).f_globals.get("__name__", "")), module, name)
        try:
            result = fn(*args, **kwargs)
        except BaseException as exc:
            _leave(token, _error_of(exc))
            raise
        _leave(token, _result_error(module, name, result))
        return result
    traced._traced = True
    setattr(cls, method, traced)


def install():
    """Wrap the names imported from one module into another, in every module loaded so far. Safe to call again."""
    try:
        loaded = {n: m for n, m in list(sys.modules.items()) if n.startswith(PACKAGE) and m is not None}
        skip = {__name__, PACKAGE + "workers"}         # workers starts endless loops: those are traced round by round, see worker()
        for full, mod in loaded.items():
            if full in skip:
                continue
            for attr, fn in list(vars(mod).items()):
                home = getattr(fn, "__module__", None)
                if (not callable(fn) or isinstance(fn, type) or not isinstance(home, str) or not home.startswith(PACKAGE)
                        or home in (full, __name__)):
                    continue
                caller, module = _short(full), _short(home)
                if (module, attr) in PER_ROW or getattr(fn, "_traced", None) == caller:
                    continue
                if hasattr(fn, "_traced"):             # imported after an earlier install(): wrap the original, not the wrapper
                    fn = fn.__wrapped__
                wrap = _wrap_connection if (module, attr) in (("core.database", "db"), ("core.database", "nf_db")) else _wrap
                setattr(mod, attr, wrap(fn, caller, module, attr))
                _wrapped.setdefault((caller, module), set()).add(attr)
        for module, attr in OWN:
            mod = loaded.get(PACKAGE + module)
            fn = getattr(mod, attr, None)
            if fn and not getattr(fn, "_traced", False):
                setattr(mod, attr, _wrap(fn, module, module, attr))
        special = loaded.get(PACKAGE + "netflow.collector")
        if special and not getattr(special._nf_packet, "_traced", False):       # the one call that comes in from outside
            special._nf_packet = _wrap(special._nf_packet, "ext.flows", "netflow.collector", "_nf_packet")
        special = loaded.get(PACKAGE + "netflow.owners")
        if special and not getattr(special._asn_run_build, "_traced", False):   # runs owner_builder.py as its own process
            special._asn_run_build = _wrap(special._asn_run_build, "netflow.owners", "netflow.owner_builder", "build", blame="netflow.owner_builder")
            _wrapped.setdefault(("netflow.owners", "netflow.owner_builder"), set()).add("build")
        special = loaded.get(PACKAGE + "notifications.telegram")
        if special:
            _wrap_method(special.TgConn, "call", "notifications.telegram")
            _wrapped.setdefault(("notifications.bot", "notifications.telegram"), set()).add("TgConn")
        _state.update(on=True, since=_state["since"] or time.time())
    except Exception:
        _fault()


# ---- the pieces of work a trace starts with ----------------------------------------------------------------------

def cycle():
    """A background loop starts its next round: its next call opens a new trace."""
    _here.trace = _here.span = None


def worker(fn):
    """`fn`, an endless background loop, with each of its rounds recorded as one trace."""
    if not _state["on"]:
        return fn

    @functools.wraps(fn)
    def run():
        _here.worker = (_short(fn.__module__), fn.__name__)
        try:
            fn()
        except BaseException as exc:                   # the loop ended, which it never should
            error = _error_of(exc)
            with _lock:
                s = _stat(_modules, _short(fn.__module__))
                s.failed, s.errors, s.rev = error, s.errors + 1, _touch()
            raise
    return run


def carry(fn):
    """`fn` for use in a new thread: its calls are recorded under the work that is going on here."""
    trace, span, mute = getattr(_here, "trace", None), getattr(_here, "span", None), getattr(_here, "mute", False)
    if trace is None and not mute:
        return fn

    @functools.wraps(fn)
    def run(*args, **kwargs):
        before = [getattr(_here, k, None) for k in ("trace", "span", "mute")]
        _here.trace, _here.span, _here.mute = trace, span, mute
        try:
            return fn(*args, **kwargs)
        finally:
            _here.trace, _here.span, _here.mute = before
    return run


def mark(module, name, note):
    """Note a step that is not a traceable call, such as a decorator that answered from the cache."""
    try:
        if getattr(_here, "trace", None) is None or getattr(_here, "mute", False):
            return
        span = getattr(_here, "span", None)
        token = _enter(span.module if span else _here.trace.module, module, name, depth=2)
        if token and token[1]:
            token[1].note = note
            token[1].by = span.name if span else ""
        _leave(token)
    except Exception:
        _fault()


def attach(app, own_blueprint):
    """Record every web request except those of the map page itself. Call it before other request hooks are added."""
    from flask import g, request

    def begin():
        _here.trace = _here.span = _here.worker = None
        _here.mute = not _state["on"] or request.blueprint == own_blueprint
        if _here.mute:
            return
        try:
            # without a rule even the method is free text from the client: never keep it, and give it one shared source
            source = f"{request.method} {request.url_rule.rule}" if request.url_rule else "(unknown address)"
            tls = isinstance(request.environ.get("werkzeug.socket"), ssl.SSLSocket)     # only HttpsServer hands these over
            with _lock:
                if tls:
                    for s in (_stat(_edges, ("ext.browser", "web.server")), _stat(_modules, "web.server")):
                        s.calls, s.last, s.rev = s.calls + 1, time.time(), _touch()
                t = _new_trace("request", source, "web.server" if tls else "ext.browser", "app")
                s = _stat(_modules, "ext.browser")
                s.calls, s.last, s.rev = s.calls + 1, t.time, t.rev
            _here.trace = g.trace_of_request = t
        except Exception:
            _fault()

    def note_status(response):
        t = g.get("trace_of_request")
        if t:
            t.status = response.status_code
            if t.status >= 500 and t.error is None:
                t.error = {"type": f"HTTP {t.status}", "module": "app", "line": 0}
        return response

    def finish(exc=None):
        t = g.pop("trace_of_request", None)
        if t:
            with _lock:
                t.end, t.closed, t.rev = time.perf_counter(), True, _touch()
        _here.trace = _here.span = None
        _here.mute = False

    app.before_request(begin)
    app.after_request(note_status)
    app.teardown_request(finish)


def attach_views(app, own_blueprint):
    """Record the function that answers each address. Call it after the blueprints are registered."""
    try:
        if not _state["on"]:
            return
        for endpoint, view in list(app.view_functions.items()):
            area, _, name = endpoint.partition(".")
            if area != own_blueprint and not getattr(view, "_traced", False):
                module = "web.routes." + area
                app.view_functions[endpoint] = _wrap(view, "app", module, name)
                _wrapped.setdefault(("app", module), set()).add(name)
    except Exception:
        _fault()


# ---- what the page reads -------------------------------------------------------------------------------------------

def _summary(t):
    return {"id": t.id, "kind": t.kind, "source": t.source, "module": t.module, "time": t.time,
            "ms": round(((time.perf_counter() if t.busy > 0 else t.end) - t.start) * 1000, 2),
            "calls": t.calls, "error": t.error, "status": t.status, "busy": t.busy > 0 or not t.closed,
            "modules": sorted({t.module} | {s.module for s in t.spans} | {s.caller for s in t.spans})}


def _stat_view(s):
    return {"calls": s.calls, "errors": s.errors, "busy": max(0, s.busy), "last": s.last, "failed": s.failed}


def live(since=0, limit=200):
    """Everything that changed after revision `since`."""
    with _lock:
        new = [t for t in _traces.values() if t.rev > since][-limit:]
        return {"rev": _rev, "now": time.time(), "on": _state["on"], "since": _state["since"], "faults": _state["faults"],
                "modules": {k: _stat_view(s) for k, s in _modules.items() if s.rev > since},
                "edges": [[a, b, _stat_view(s)] for (a, b), s in _edges.items() if s.rev > since],
                "traces": [_summary(t) for t in new], "oldest": {k: ids[0] for k, ids in _by_source.items() if ids}}


def trace(trace_id):
    with _lock:
        t = _traces.get(trace_id)
        if t is None:
            return None
        return {**_summary(t), "caller": t.caller, "more": t.more, "spans": [
            {"up": s.up, "caller": s.caller, "by": s.by, "module": s.module, "name": s.name, "start": round(s.start, 2),
             "ms": round((time.perf_counter() - t.start) * 1000 - s.start if s.busy > 0 else s.ms, 2),
             "calls": s.calls, "errors": s.errors, "busy": s.busy > 0, "error": s.error, "note": s.note,
             "outside": OUTSIDE.get((s.module, s.name))} for s in t.spans]}


def recent(module):
    """The last calls of one module, newest first."""
    with _lock:
        s = _modules.get(module)
        return [{"time": w, "caller": c, "by": by, "name": n, "ms": round(ms, 2), "error": e, "trace": i if i in _traces else None}
                for w, c, by, n, ms, e, i in reversed(s.recent)] if s else []


def wrapped():
    """{(caller, callee): names} that are recorded."""
    return {k: set(v) for k, v in _wrapped.items()}
