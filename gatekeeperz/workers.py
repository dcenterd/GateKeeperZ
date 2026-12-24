"""Background threads. All live state is in this process's memory: run exactly ONE process, never several workers."""
import threading

from gatekeeperz import tracing
from gatekeeperz.config import WIFI_ENABLED
from gatekeeperz.monitors.dns import dns_poller
from gatekeeperz.monitors.health import health_poller
from gatekeeperz.monitors.interfaces import if_poller
from gatekeeperz.monitors.latency import latency_poller
from gatekeeperz.monitors.routeros import routeros_loop
from gatekeeperz.monitors.speedtest import speedtest_loop
from gatekeeperz.monitors.wan import wan_poller
from gatekeeperz.monitors.wifi import wifi_poller
from gatekeeperz.netflow.collector import netflow_listener
from gatekeeperz.netflow.names import nf_names_loop
from gatekeeperz.netflow.owners import asn_loop
from gatekeeperz.notifications.alerts import alerts_loop
from gatekeeperz.notifications.bot import bot_listener
from gatekeeperz.notifications.telegram import notifier
from gatekeeperz.services.backup import backup_loop
from gatekeeperz.services.maintenance import maintenance

WORKERS = (wan_poller, health_poller, maintenance, backup_loop, if_poller, latency_poller, dns_poller, notifier,
           alerts_loop, bot_listener, netflow_listener, nf_names_loop, asn_loop,
           speedtest_loop, routeros_loop)


def start_workers():
    for fn in WORKERS + ((wifi_poller,) if WIFI_ENABLED else ()):
        threading.Thread(target=tracing.worker(fn), name=fn.__name__, daemon=True).start()
