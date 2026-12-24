"""Reads this program's own source files and lists its modules and how they are connected, for the System map page.

The connections come from the code itself (its import statements), so the map cannot fall behind. Only the plain-language
texts below are written by hand; tests/test_tracing.py fails when a module or a group connection has none.
"""
import ast
from functools import lru_cache
from pathlib import Path

from gatekeeperz.config import BASE
from gatekeeperz.tracing import PER_ROW

ROOT = Path(__file__).resolve().parent.parent
PREFIX = "gatekeeperz"

GROUPS = {
    "start": ("Start-up", "Starts the web server and the background workers"),
    "access": ("Web access", "Receives every request and checks who may see what"),
    "routes": ("Web pages and data", "One module per area of the dashboard"),
    "services": ("Services", "Calculations and jobs"),
    "notifications": ("Notifications", "Telegram messages, alerts, reports"),
    "monitors": ("Monitors", "Background workers that take readings"),
    "netflow": ("NetFlow", "Which sites the devices talk to"),
    "router": ("Router access", "Everything that asks the MikroTik"),
    "core": ("Shared core", "Used by all the others"),
    "people": ("Users", ""), "mikrotik": ("MikroTik router", ""), "internet": ("Internet", ""), "files": ("Database files", ""),
}

ABOUT = {
    "mikrotik_usage": "The program you start. Builds the app, starts the workers, then opens the web port.",
    "app": "Puts the web application together: prepares the databases, then adds the access checks and all pages.",
    "workers": "Starts each background worker in its own thread.",
    "config": "All start-up options (router address, ports, intervals), read once from environment variables.",
    "tracing": "Records which module calls which, so that this page can show it.",
    "core.cache": "Keeps answers in memory for a few seconds, so that several open dashboards do not repeat the same work.",
    "core.database": "Opens the database files. All reading and writing of saved data goes through here.",
    "core.formatting": "Small helpers that turn raw values into numbers, times and text.",
    "core.schema": "Creates the database tables on first start and upgrades older ones.",
    "core.security": "Checks passwords and the list of allowed IP addresses.",
    "core.settings": "Everything set on the Settings page. Held in memory and saved in the database.",
    "core.timezone": "The display time zone, and when a day starts in it.",
    "router.snmp": "Asks the router for values over SNMP, the main way of reading it.",
    "router.rest": "Asks the router over its REST interface, for the things SNMP does not offer. Needs a router login.",
    "router.oids": "The list of SNMP addresses: which number on the router means what.",
    "router.wan": "Reads the byte counters and addresses of the internet port.",
    "router.wifi": "Reads the connected Wi-Fi devices, with their traffic, signal and name.",
    "router.health": "Reads processor load, memory, temperature and uptime.",
    "router.interfaces": "Reads the list of ports and tunnels, and which of them are up.",
    "monitors.wan": "Every few seconds, saves how much internet traffic went through, and notices when the router stops answering.",
    "monitors.wifi": "Every few seconds, saves the traffic of each Wi-Fi device.",
    "monitors.health": "Saves the router's processor, memory and temperature once a minute.",
    "monitors.interfaces": "Watches ports and VPN tunnels: traffic, and when they go up or down.",
    "monitors.latency": "Pings the internet and the local network, and works out outages from the answers.",
    "monitors.dns": "Measures how fast the DNS servers answer.",
    "monitors.speedtest": "Measures the download and upload speed to the chosen servers, on a schedule or when asked.",
    "monitors.routeros": "Compares the router's RouterOS version with the newest one from MikroTik. Never installs anything.",
    "netflow.collector": "Receives the flow records sent by the router and adds them up per device and site.",
    "netflow.names": "Turns IP addresses and ports into site and service names.",
    "netflow.owners": "Looks up which company owns an IP address, in a list kept on this machine.",
    "netflow.owner_builder": "Converts the downloaded owner list into a fast file. Runs as a separate process.",
    "services.usage": "Adds up saved traffic per hour, day, week and month.",
    "services.devices": "Usage per device: today, this month, limits, and unusual days.",
    "services.heatmap": "Works out the busiest hours for the heat map.",
    "services.quality": "Works out the internet quality figures from the saved ping results.",
    "services.disk": "Checks how full the disk is.",
    "services.wan_ip": "Finds the public address of the connection, and keeps a history of it.",
    "services.backup": "Makes the daily, weekly, monthly and manual backups, and removes old ones.",
    "services.maintenance": "Once an hour, deletes data that is older than you want to keep.",
    "services.code_map": "Reads the program's own files to draw this map.",
    "notifications.alerts": "Checks the alert rules every 30 seconds.",
    "notifications.report": "Writes the daily usage report.",
    "notifications.period_report": "Writes the weekly and monthly reports, and sends them when they are due.",
    "notifications.template": "The common layout of all Telegram messages.",
    "notifications.dns_chart": "Draws the DNS chart that is sent with the \"DNS lookups failing\" alert.",
    "notifications.picture": "Draws lines, boxes and text into a PNG picture.",
    "notifications.telegram": "Sends messages to Telegram, from a queue so that nothing has to wait for it.",
    "notifications.bot": "Answers commands typed to the Telegram bot, such as \"report\".",
    "web.server": "The HTTPS server. Accepts the connections and sends http:// visitors on to https://.",
    "web.auth": "Decides for every request: is the address allowed, and is a login needed?",
    "web.params": "Reads the numbers in a page address, and refuses invalid ones.",
    "web.routes.account": "Login, logout and changing the password.",
    "web.routes.backups": "Lists, starts, downloads and deletes backups.",
    "web.routes.database": "The Database page: table sizes, rows and clean-up.",
    "web.routes.devices": "Data for the Wi-Fi devices page.",
    "web.routes.history": "Data for the History page and its downloads.",
    "web.routes.interfaces": "Data about ports and VPN tunnels.",
    "web.routes.monitoring": "Data about latency, DNS, router health, outages and disk.",
    "web.routes.netflow": "Data about visited sites and services.",
    "web.routes.pages": "The pages themselves, with their scripts and styles.",
    "web.routes.settings": "Reads and saves the Settings page; sends the Telegram test.",
    "web.routes.speedtest": "Speed test results, and the buttons that start a test.",
    "web.routes.system_map": "This page and its data.",
    "web.routes.wan": "Data for the WAN usage page: live speed, totals and addresses.",
}

# What a module hands to the modules that call it; used as the label of the connection
GIVES = {
    "app": "the finished web application", "workers": "running background workers", "config": "start-up options", "tracing": "recording of calls",
    "core.cache": "a recent answer from memory", "core.database": "saved data, read or written", "core.formatting": "readable numbers and times",
    "core.schema": "ready database tables", "core.security": "password and address checks", "core.settings": "saved settings",
    "core.timezone": "day boundaries in the chosen time zone", "router.snmp": "values read over SNMP", "router.rest": "values read over REST",
    "router.oids": "SNMP addresses", "router.wan": "WAN byte counters", "router.wifi": "connected Wi-Fi devices", "router.health": "processor, memory, temperature",
    "router.interfaces": "ports and tunnels, up or down", "monitors.wan": "state of the router connection", "monitors.wifi": "devices online now",
    "monitors.health": "latest router health", "monitors.interfaces": "port states and downtime", "monitors.latency": "ping targets and outages",
    "monitors.dns": "DNS checks and server names", "monitors.speedtest": "speed tests and their progress",
    "monitors.routeros": "installed and newest RouterOS version", "netflow.collector": "state of the flow collector", "netflow.names": "site and service names",
    "netflow.owners": "owner and country of an address", "netflow.owner_builder": "the owner list as a fast file", "services.usage": "traffic totals",
    "services.devices": "usage and limits per device", "services.heatmap": "busiest hours", "services.quality": "quality figures", "services.disk": "disk usage",
    "services.wan_ip": "public addresses", "services.backup": "backup files and progress", "services.maintenance": "clean-up and the table list",
    "services.code_map": "modules and connections", "notifications.alerts": "alert checks", "notifications.report": "the report text", "notifications.period_report": "the weekly or monthly report",
    "notifications.dns_chart": "the DNS chart as a picture", "notifications.picture": "drawing tools",
    "notifications.template": "formatted message text", "notifications.telegram": "messages sent to Telegram", "notifications.bot": "answers to bot commands",
    "web.server": "the open HTTPS port", "web.auth": "access and login decisions", "web.params": "checked numbers from the address",
}

EXTERNAL = {   # node -> (group, name, description)
    "ext.browser": ("people", "Browser", "Anyone who has the dashboard open."),
    "ext.telegram": ("people", "Telegram", "Telegram's servers: they deliver the alerts and the report, and pass on bot commands."),
    "ext.snmp": ("mikrotik", "SNMP", "The router's SNMP service."),
    "ext.rest": ("mikrotik", "REST", "The router's REST interface."),
    "ext.flows": ("mikrotik", "Flow export", "The router sends NetFlow records here by itself, when that is switched on."),
    "ext.dns": ("internet", "DNS servers", "The DNS servers chosen in Settings."),
    "ext.ping": ("internet", "Ping targets", "The addresses pinged for the latency checks; one of them is in the local network."),
    "ext.speed": ("internet", "Speed servers", "The speed test servers chosen in Settings, internal and external."),
    "ext.updates": ("internet", "RouterOS news", "upgrade.mikrotik.com, which names the newest RouterOS version."),
    "ext.lookup": ("internet", "Address lookup", "ifconfig.me and ipnumberia.com, which report the public address."),
    "ext.rdns": ("internet", "Reverse DNS", "Finds the name that belongs to an IP address."),
    "ext.owners": ("internet", "Owner list", "iptoasn.com, where the IP owner list is downloaded."),
    "ext.usage_db": ("files", "usage.db", "The main database: traffic, devices, settings, events."),
    "ext.netflow_db": ("files", "netflow.db", "The NetFlow database: visited sites per device."),
}
SEPARATE = "It opens the file itself, so only the work around it is recorded."
EXTERNAL_LINKS = (   # caller, called, what passes, why it is not recorded (None = it is)
    ("ext.browser", "web.server", "page requests (HTTPS)", None),
    ("ext.browser", "app", "page requests", None),
    ("web.server", "app", "requests, after decryption", None),
    ("router.snmp", "ext.snmp", "SNMP questions; values come back", None),
    ("router.rest", "ext.rest", "REST requests; lists come back", None),
    ("ext.flows", "netflow.collector", "flow records", None),
    ("monitors.dns", "ext.dns", "test lookups, timed", None),
    ("monitors.latency", "ext.ping", "pings, timed", None),
    ("monitors.speedtest", "ext.speed", "test data in both directions, timed", None),
    ("monitors.routeros", "ext.updates", "\"what is the newest version?\"", None),
    ("services.wan_ip", "ext.lookup", "\"what is my address?\"", None),
    ("netflow.names", "ext.rdns", "addresses; names come back", None),
    ("netflow.owners", "ext.owners", "download of the list", "The download is one step inside refresh_owner_list, which is recorded as a whole."),
    ("notifications.telegram", "ext.telegram", "messages out, bot commands in", None),
    ("core.database", "ext.usage_db", "SQL", None),
    ("core.database", "ext.netflow_db", "SQL", None),
    ("services.backup", "ext.usage_db", "a full copy", SEPARATE),
    ("services.backup", "ext.netflow_db", "a full copy", SEPARATE),
    ("web.routes.database", "ext.usage_db", "a copy to download", SEPARATE),
    ("core.schema", "ext.usage_db", "tables and upgrades", SEPARATE),
    ("core.schema", "ext.netflow_db", "tables and upgrades", SEPARATE),
)

MAIN_LINKS = (   # the arrows between groups that are always shown: from, to, label
    ("people", "access", "page requests"), ("access", "routes", "allowed requests"), ("start", "monitors", "starts the background workers"),
    ("routes", "services", "asks for totals"), ("services", "netflow", "site owners"), ("notifications", "services", "usage, limits"),
    ("notifications", "monitors", "connection checks"), ("notifications", "people", "alerts, reports"), ("monitors", "router", "asks for readings"),
    ("netflow", "router", "DNS names"), ("router", "mikrotik", "SNMP, REST"), ("mikrotik", "netflow", "flow records"),
    ("monitors", "internet", "pings, DNS tests"), ("netflow", "internet", "names, owner list"), ("core", "files", "SQL"),
)


def group_of(module):
    if module in EXTERNAL:
        return EXTERNAL[module][0]
    if module in ("mikrotik_usage", "app", "workers"):
        return "start"
    if module in ("config", "tracing"):
        return "core"
    if module.startswith("web.routes."):
        return "routes"
    head = module.split(".")[0]
    return "access" if head == "web" else head


def source_files():
    """{module: path}"""
    files = {".".join(p.relative_to(ROOT).with_suffix("").parts): p for p in sorted(ROOT.rglob("*.py")) if p.name != "__init__.py"}
    start = BASE / "mikrotik_usage.py"
    return {"mikrotik_usage": start, **files} if start.is_file() else files


def imports(module, tree, modules):
    """(called module, imported name; "" for the module itself) for every import of another module of the program."""
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 0 and (node.module or "").split(".")[0] == PREFIX:
            base = node.module[len(PREFIX) + 1:]
            for a in node.names:
                inner = f"{base}.{a.name}".lstrip(".")
                if inner in modules:
                    yield inner, ""
                elif base in modules:
                    yield base, a.name


def _kinds(tree):
    out = {}
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out[n.name] = "function"
        elif isinstance(n, ast.ClassDef):
            out[n.name] = "class"
        elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Lambda):
            out.update((t.id, "function") for t in n.targets if isinstance(t, ast.Name))
    return out


def _why_not(caller, module, names, kinds):
    if module == "tracing":
        return "Calls to the recorder itself are not recorded."
    if module == "netflow.owner_builder":
        return ""
    if any((module, n) in PER_ROW for n in names):
        return "Called once for every row of a long list. Left out to keep the pages fast."
    if caller == "mikrotik_usage":
        return "Happens once at start-up, before recording begins."
    if module == "config" or all(kinds.get(n, "value") == "value" for n in names):
        return "Reads values straight from memory. That is not a call, so there is nothing to record."
    if all(kinds.get(n) in ("class", "value") for n in names):
        return "Uses its definitions only; no call to record."
    return "Applied once at start-up, not per request."


@lru_cache(maxsize=1)
def read_code():
    """The modules and their connections. The files are read once; they only change with an update, which restarts the program."""
    files = source_files()
    text = {m: p.read_text(encoding="utf-8") for m, p in files.items()}
    trees = {m: ast.parse(t) for m, t in text.items()}
    kinds = {m: _kinds(t) for m, t in trees.items()}
    links = {}
    for m, tree in trees.items():
        for called, name in imports(m, tree, files):
            links.setdefault((m, called), set()).update([name] if name else [])
    modules = {m: {"group": group_of(m), "name": m.split(".")[-1], "about": ABOUT.get(m, ast.get_docstring(trees[m]) or ""),
                   "file": str(p.relative_to(BASE)), "lines": text[m].count("\n")} for m, p in files.items()}
    return modules, links, kinds


def code_map(recorded, own):
    """Everything the page draws. `recorded` = {(caller, called): names} from tracing; `own` = the page's own module."""
    modules, links, kinds = read_code()
    nodes = {**modules, **{k: {"group": g, "name": n, "about": a, "external": True} for k, (g, n, a) in EXTERNAL.items()}}
    out = []
    for (a, b), names in sorted(links.items()):
        traced = sorted(recorded.get((a, b), ()))
        started = a == "workers" and b not in ("config", "tracing")
        marked = b in ("web.auth", "core.cache") and names & {"login_required", "cached"}
        why = None
        if own in (a, b):
            why = "This page leaves its own requests out, or it would mostly show itself."
        elif not (traced or started or marked):
            why = _why_not(a, b, names, kinds[b])
        out.append({"from": a, "to": b, "names": sorted(names), "what": "its pages" if b.startswith("web.routes.") else GIVES.get(b, ""),
                    "why": why})
    for a, b, what, why in EXTERNAL_LINKS:
        out.append({"from": a, "to": b, "names": [], "what": what, "why": why})
    return {"groups": {k: {"name": n, "about": a} for k, (n, a) in GROUPS.items()}, "modules": nodes, "links": out,
            "main": [{"from": a, "to": b, "what": w} for a, b, w in MAIN_LINKS]}
