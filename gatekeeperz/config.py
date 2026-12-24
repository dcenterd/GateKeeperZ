"""Configuration: every environment variable, read once at start-up.

Environment variables:
    MT_HOST            router IP                          (default 192.168.88.1)
    MT_SNMP_COMMUNITY  SNMP community                     (default public)
    MT_SNMP_PORT       SNMP port                          (default 161)
    MT_SNMP_VERSION    2c or 1                            (default 2c)
    MT_IFACE           WAN interface name                 (default ether2)
    MT_POLL            seconds between WAN samples        (default 10)
    MT_IF_POLL         seconds between Interfaces & tunnels samples (default 10, kept in full for 7 days)
    MT_KEEP_DAYS       days of raw WAN samples to keep    (default 90)
    MT_ADMIN_USER / MT_ADMIN_PASSWORD  first-start login for Settings / Database
                       (default admin / admin; change it on the Settings page afterwards)
    MT_PUBLIC          1 = dashboards are open, only Settings / Database need login (default)
                       0 = every page needs the login
    MT_HEALTH_POLL     seconds between router-health samples (CPU, memory, temperature) (default 60)
    MT_PING_POLL       seconds between latency checks (needs the `ping` command)  (default 30)
    MT_DNS_POLL        seconds between DNS checks (default 60; also editable on the Settings page)
    Telegram, alerts, the daily report, device limits and ping targets are set on the
    Settings page (they are stored in the database, not in environment variables).
    MT_HISTORY_DAYS    days of hourly history to keep, for both WAN and Wi-Fi; this is what the
                       month picker (/history) reads       (default 190 = about 6 months)
    WEB_PORT           dashboard port                     (default 8080)
    WEB_HTTPS          1 = HTTPS, with http:// addresses sent on to https:// (default)
                       0 = plain HTTP, e.g. behind a reverse proxy that does the HTTPS
    WEB_CERT / WEB_KEY your own certificate (full chain) and key, PEM files
                       (default: a self-signed one in tls/ next to the database, made at first start)
    WEB_NAMES          extra names or addresses for the self-signed certificate, comma-separated
    MT_NETFLOW_PORT    UDP port that receives NetFlow     (default 2055; switched on in Settings)
    MT_NETFLOW_DB      NetFlow database file              (default netflow.db next to usage.db)
    MT_DB              database file                      (default usage.db next to mikrotik_usage.py)

  Wi-Fi devices (all optional):
    MT_WIFI            1 = track Wi-Fi clients, 0 = off   (default 1)
    MT_WIFI_OID        registration table entry OID
                                         (default 1.3.6.1.4.1.14988.1.1.1.2.1 = mtxrWlRtabEntry;
                                          for CAPsMAN use 1.3.6.1.4.1.14988.1.1.1.9.1)
    MT_WIFI_COL_STRENGTH / _TX / _RX / _UPTIME   column numbers inside that entry
                                         (default 3 / 4 / 5 / 11)
    MT_WIFI_POLL       seconds between Wi-Fi samples      (default = MT_POLL)
    MT_WIFI_KEEP_DAYS  days of raw Wi-Fi samples to keep  (default 35)
    MT_WIFI_SWAP       1 = swap download/upload           (default 0)
    MT_WIFI_SOURCE     auto = SNMP, falling back to the REST API when the SNMP table is empty
                       snmp / rest = use only that           (default auto)
    REST fallback (RouterOS 7 `wifi` package has no SNMP client table):
      MT_URL           base URL, e.g. http://192.168.88.1     (default http://<MT_HOST>)
      MT_USER / MT_PASS  read-only router login               (default monitor / empty)
      MT_WIFI_PATH     REST path   (default interface/wifi/registration-table)
    MT_BACKUP_DIR      folder for database backups        (default backups/ next to mikrotik_usage.py)
    MT_DISK_PATH       disk watched by the disk tile      (default /opt)
    MT_ASN_URL         download address of the offline IP owner list
    MT_ROS_URL         where the newest RouterOS version is looked up (default MikroTik's own update site)
    MT_TRACE           1 = record which module calls which, for the System map page (default)
                       0 = off: the map is still shown, without live activity
"""
import os
from pathlib import Path

HOST = os.getenv("MT_HOST", "192.168.88.1")
COMMUNITY = os.getenv("MT_SNMP_COMMUNITY", "public")
SNMP_PORT = os.getenv("MT_SNMP_PORT", "161")
SNMP_VERSION = os.getenv("MT_SNMP_VERSION", "2c")
IFACE = os.getenv("MT_IFACE", "ether2")          # your WAN interface
POLL_SECONDS = int(os.getenv("MT_POLL", "10"))
IF_POLL = max(5, int(os.getenv("MT_IF_POLL", "10")))   # Interfaces & tunnels sample interval
IF_RAW_DAYS = 7                                          # interface samples are kept this long (= longest chart window)
KEEP_DAYS = int(os.getenv("MT_KEEP_DAYS", "90"))
WEB_PORT = int(os.getenv("WEB_PORT", "8080"))
WEB_HTTPS = os.getenv("WEB_HTTPS", "1").strip() != "0"
WEB_CERT = os.getenv("WEB_CERT", "").strip()
WEB_KEY = os.getenv("WEB_KEY", "").strip() or WEB_CERT      # one file may hold both
WEB_NAMES = os.getenv("WEB_NAMES", "")
WIFI_ENABLED = os.getenv("MT_WIFI", "1") == "1"
WIFI_OID = os.getenv("MT_WIFI_OID", "1.3.6.1.4.1.14988.1.1.1.2.1").strip(".")
COL_STRENGTH = int(os.getenv("MT_WIFI_COL_STRENGTH", "3"))
COL_TX = int(os.getenv("MT_WIFI_COL_TX", "4"))
COL_RX = int(os.getenv("MT_WIFI_COL_RX", "5"))
COL_UPTIME = int(os.getenv("MT_WIFI_COL_UPTIME", "11"))
WIFI_POLL = int(os.getenv("MT_WIFI_POLL", str(POLL_SECONDS)))
WIFI_KEEP_DAYS = int(os.getenv("MT_WIFI_KEEP_DAYS", "35"))
WIFI_SOURCE = os.getenv("MT_WIFI_SOURCE", "auto")
BASE_URL = os.getenv("MT_URL", f"http://{HOST}").rstrip("/")
REST_USER = os.getenv("MT_USER", "monitor")
REST_PASS = os.getenv("MT_PASS", "")
WIFI_PATH = os.getenv("MT_WIFI_PATH", "interface/wifi/registration-table").strip("/")
PUBLIC = os.getenv("MT_PUBLIC", "1") == "1"
HEALTH_POLL = int(os.getenv("MT_HEALTH_POLL", "60"))
HEALTH_KEEP_DAYS = 30
PING_POLL = int(os.getenv("MT_PING_POLL", "30"))
DNS_POLL = int(os.getenv("MT_DNS_POLL", "60"))
TG_API = os.getenv("MT_TG_API", "https://api.telegram.org").rstrip("/")
HISTORY_DAYS = int(os.getenv("MT_HISTORY_DAYS", "190"))
WIFI_SWAP = os.getenv("MT_WIFI_SWAP", "0") == "1"
PALETTE_SIZE = 10                                 # must match the palette in devices.html
BASE = Path(__file__).resolve().parent.parent          # the folder that holds mikrotik_usage.py
STATIC_DIR = Path(__file__).resolve().parent / "static"
DB_PATH = os.getenv("MT_DB", str(BASE / "usage.db"))
NF_DB_PATH = os.getenv("MT_NETFLOW_DB", str(Path(DB_PATH).with_name("netflow.db")))     # NetFlow lives in its own file
TLS_DIR = Path(DB_PATH).with_name("tls")                 # the self-signed certificate and its key
BACKUP_DIR = Path(os.getenv("MT_BACKUP_DIR", str(BASE / "backups")))
DISK_PATH = os.getenv("MT_DISK_PATH", "/opt")
NF_PORT = int(os.getenv("MT_NETFLOW_PORT", "2055"))
ASN_URL = os.getenv("MT_ASN_URL", "https://iptoasn.com/data/ip2asn-combined.tsv.gz")
ROS_URL = os.getenv("MT_ROS_URL", "https://upgrade.mikrotik.com/routeros").rstrip("/")
TRACE = os.getenv("MT_TRACE", "1") == "1"
ASN_PATH = Path(DB_PATH).with_name("ip2asn.tsv.gz")
ASN_BIN = Path(DB_PATH).with_name("ip2asn.bin")
