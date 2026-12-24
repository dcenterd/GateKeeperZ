"""Turns remote IPs and ports into site and service names (router DNS cache, then reverse DNS)."""
import re
import socket
import time
from functools import lru_cache

from gatekeeperz import tracing
from gatekeeperz.config import REST_PASS
from gatekeeperz.core.database import nf_db
from gatekeeperz.core.settings import get_setting
from gatekeeperz.netflow.collector import COLLECTOR
from gatekeeperz.router.rest import rest_get

_BRANDS = {}
for _label, _doms in {
    "YouTube": "youtube.com youtu.be googlevideo.com ytimg.com ggpht.com youtube-nocookie.com",
    "Google": "dns.google google.com gstatic.com googleapis.com 1e100.net googleusercontent.com gvt1.com gvt2.com googleadservices.com doubleclick.net googlesyndication.com google-analytics.com",
    "Netflix": "netflix.com nflxvideo.net nflximg.net nflxext.com nflxso.net netflix.net",
    "Facebook": "facebook.com fbcdn.net fbsbx.com facebook.net fb.com",
    "Instagram": "instagram.com cdninstagram.com",
    "WhatsApp": "whatsapp.com whatsapp.net",
    "TikTok": "tiktok.com tiktokcdn.com tiktokv.com byteoversea.com ibytedtos.com musical.ly bytedance.com",
    "Spotify": "spotify.com scdn.co spotifycdn.com spotilocal.com",
    "Apple": "apple.com icloud.com mzstatic.com aaplimg.com apple-dns.net cdn-apple.com",
    "Microsoft": "microsoft.com windowsupdate.com msftconnecttest.com live.com office.com office365.com microsoftonline.com msedge.net azureedge.net azure.com xboxlive.com bing.com skype.com msn.com windows.com",
    "Amazon": "amazon.com media-amazon.com ssl-images-amazon.com",
    "Prime Video": "primevideo.com amazonvideo.com aiv-cdn.net aiv-delivery.net pv-cdn.net",
    "Amazon AWS": "amazonaws.com cloudfront.net awsstatic.com",
    "Cloudflare": "cloudflare.com cloudflare.net cloudflarestream.com one.one.one.one",
    "Akamai (CDN)": "akamaitechnologies.com akamai.net akamaiedge.net akamaihd.net edgekey.net edgesuite.net",
    "Fastly (CDN)": "fastly.net fastlylb.net fastly.com",
    "Telegram": "telegram.org t.me telegram.me",
    "Twitch": "twitch.tv ttvnw.net jtvnw.net twitchcdn.net",
    "Steam": "steampowered.com steamcontent.com steamstatic.com steamserver.net valve.net steamcommunity.com",
    "Discord": "discord.com discordapp.com discord.gg discord.media discordapp.net",
    "Zoom": "zoom.us zoom.com zoomgov.com",
    "X (Twitter)": "twitter.com x.com twimg.com t.co",
    "Reddit": "reddit.com redd.it redditmedia.com redditstatic.com",
    "Snapchat": "snapchat.com sc-cdn.net snap-dev.net",
    "GitHub": "github.com githubusercontent.com githubassets.com",
    "Dropbox": "dropbox.com dropboxstatic.com dropboxusercontent.com",
    "OpenAI": "openai.com chatgpt.com oaistatic.com oaiusercontent.com",
    "Anthropic": "anthropic.com claude.ai claudeusercontent.com",
    "Wikipedia": "wikipedia.org wikimedia.org",
    "Samsung": "samsung.com samsungcloud.com samsungosp.com samsungqbe.com",
    "Quad9 DNS": "quad9.net",
    "OpenDNS": "opendns.com",
}.items():
    for _d in _doms.split():
        _BRANDS[_d] = _label
KNOWN_IPS = {                     # public DNS resolvers: stable addresses, never in the router's DNS cache
    "8.8.8.8": "dns.google", "8.8.4.4": "dns.google", "1.1.1.1": "one.one.one.one", "1.0.0.1": "one.one.one.one",
    "9.9.9.9": "dns.quad9.net", "149.112.112.112": "dns.quad9.net", "208.67.222.222": "resolver1.opendns.com",
    "208.67.220.220": "resolver2.opendns.com",
}
_SLD = {"co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.nz", "co.jp", "co.in", "co.za", "com.br", "com.tr", "com.cn", "com.mx", "com.sa", "com.eg", "co.il", "com.ua"}


def site_label(name, ip):
    """Friendly site / app name for a remote IP, from its DNS name; the plain IP if it has no name."""
    if not name:
        return ip
    n = name.lower().rstrip(".")
    parts = n.split(".")
    for i in range(len(parts)):
        hit = _BRANDS.get(".".join(parts[i:]))
        if hit:
            return hit
    if len(parts) >= 3 and ".".join(parts[-2:]) in _SLD:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


# ---------- apps: one name per app, for the Apps card ----------
META_SHARED, UNKNOWN_APP = "Meta (shared)", "Unknown"
_APP_NAMES = {                    # site_label() -> app name, where they differ
    "Anthropic": "Claude", "OpenAI": "ChatGPT", "awsglobalaccelerator.com": "Amazon AWS", "digitalocean.com": "DigitalOcean",
    "canonical.com": "Ubuntu", "ubuntu.com": "Ubuntu", "snapcraft.io": "Ubuntu", "launchpad.net": "Ubuntu",
}
_OWNER_APPS = [(re.compile(rx, re.I), app) for rx, app in (      # owner of an address without a name -> app
    (r"\bwhatsapp\b", "WhatsApp"), (r"\bfacebook\b|\bmeta platforms\b", META_SHARED), (r"\btelegram\b", "Telegram"),
    (r"\banthropic\b", "Claude"), (r"\bopenai\b", "ChatGPT"), (r"\bgoogle llc\b", "Google"), (r"\bnetflix\b", "Netflix"),
    (r"\btiktok\b|\bbytedance\b", "TikTok"), (r"\bspotify\b", "Spotify"), (r"\bapple inc\b", "Apple"), (r"\bmicrosoft\b", "Microsoft"),
    (r"\bamazon\b", "Amazon AWS"), (r"\bcloudflare\b", "Cloudflare"), (r"\bakamai (tech|intern)", "Akamai (CDN)"),
    (r"\bfastly\b", "Fastly (CDN)"), (r"\btwitch\b", "Twitch"), (r"\bvalve corp", "Steam"), (r"\bdiscord\b", "Discord"),
    (r"\bzoom (video|communications)", "Zoom"), (r"\btwitter\b|\bx corp\b", "X (Twitter)"), (r"\breddit\b", "Reddit"),
    (r"\bsnap inc\b", "Snapchat"), (r"\bgithub\b", "GitHub"), (r"\bdropbox\b", "Dropbox"), (r"\bwikimedia\b", "Wikipedia"),
    (r"\bcanonical group\b", "Ubuntu"), (r"\bdigitalocean\b", "DigitalOcean"))]


@lru_cache(maxsize=4096)                      # few owners, many addresses
def _owner_app(owner):
    return next((a for rx, a in _OWNER_APPS if rx.search(owner)), owner or UNKNOWN_APP)


def app_label(name, owner, proto, port):
    """App behind a remote address, from its DNS name ("" if none) and the owner of the address.
    WhatsApp, Instagram and Facebook share Meta's servers. Only some server names tell which app it is
    (whatsapp-cdn-shv-01-abc1.fbcdn.net); the others stay "Meta (shared)" instead of a guess."""
    n = (name or "").lower().rstrip(".")
    label = site_label(n, "") if n else ""
    app = _APP_NAMES.get(label, label)
    if not app:
        app = _owner_app(owner or "")
    if app in ("Facebook", META_SHARED):
        host = n.split(".")[0]
        if "whatsapp" in host or "-wa-" in host or (proto, port) == (6, 5222):       # 5222: only WhatsApp chats use it at Meta
            return "WhatsApp"
        if "instagram" in host or "-ig-" in host:
            return "Instagram"
        if "-shv-" in host or ".c10r." in n:                                         # a Meta server that several apps use
            return META_SHARED
    if n.endswith(".bc.googleusercontent.com"):                                      # rented servers, not Google's own apps
        return "Google Cloud"
    return app


_SERVICES = {
    (6, 443): "HTTPS", (17, 443): "QUIC / HTTP3", (6, 80): "HTTP", (17, 80): "QUIC / HTTP3 (80)", (6, 8080): "HTTP (8080)",
    (6, 8443): "HTTPS (8443)", (17, 53): "DNS", (6, 53): "DNS", (6, 853): "DNS over TLS", (17, 123): "NTP (time)",
    (6, 22): "SSH", (6, 25): "Mail (SMTP)", (6, 465): "Mail (SMTP)", (6, 587): "Mail (SMTP)", (6, 110): "Mail (POP3)",
    (6, 995): "Mail (POP3)", (6, 143): "Mail (IMAP)", (6, 993): "Mail (IMAP)", (6, 5228): "Google push (FCM)",
    (6, 5222): "Chat (XMPP / WhatsApp)", (6, 1935): "Live video (RTMP)", (17, 51820): "VPN (WireGuard)",
    (17, 1194): "VPN (OpenVPN)", (6, 1194): "VPN (OpenVPN)", (17, 500): "VPN (IPsec)", (17, 4500): "VPN (IPsec)",
    (6, 3389): "Remote Desktop", (6, 445): "File sharing (SMB)", (6, 554): "Camera / video (RTSP)",
    (6, 1883): "MQTT (smart home)", (6, 8883): "MQTT (smart home)", (17, 5060): "VoIP (SIP)", (6, 5060): "VoIP (SIP)",
    (6, 5061): "VoIP (SIP)", (17, 3478): "Calls (STUN)", (17, 3479): "Calls (STUN)", (17, 3480): "Calls (STUN)",
    (17, 3481): "Calls (STUN)", (6, 3478): "Calls (STUN)",
}
_PROTOS = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "IPsec ESP"}


def service_label(proto, port):
    if (proto, port) in _SERVICES:
        return _SERVICES[(proto, port)]
    if proto in (6, 17) and 6881 <= port <= 6889:
        return "BitTorrent"
    if proto == 17 and 19302 <= port <= 19309:
        return "Calls (Google Meet / WebRTC)"
    if proto in (6, 17):
        return f"{_PROTOS[proto]} {port}" if port else f"{_PROTOS[proto]} (other ports)"
    return _PROTOS.get(proto, f"Protocol {proto}")


def nf_dns_cache():
    """Learn IP -> name from the router's DNS cache (needs the REST login). Follows CNAME chains back to the name asked for."""
    if not REST_PASS:
        COLLECTOR["dns"] = "Router DNS cache not used (set MT_PASS to enable); reverse DNS only"
        return
    try:
        rows = rest_get("ip/dns/cache")
    except Exception as exc:
        COLLECTOR["dns"] = f"Could not read the router DNS cache ({exc})"
        return
    alias = {}
    for r in rows:
        if r.get("type") == "CNAME" and r.get("data") and r.get("name"):
            alias.setdefault(str(r["data"]).lower().rstrip("."), str(r["name"]))
    now, out = int(time.time()), []
    for r in rows:
        if r.get("type") in ("A", "AAAA") and r.get("data") and r.get("name"):
            cur = str(r["name"])
            for _ in range(6):
                nxt = alias.get(cur.lower().rstrip("."))
                if not nxt or nxt == cur:
                    break
                cur = nxt
            out.append((r["data"], cur.lower().rstrip("."), "dns", now))
    with nf_db() as con:
        con.executemany("INSERT INTO nf_names (ip, name, src, ts) VALUES (?, ?, ?, ?) "
                        "ON CONFLICT(ip) DO UPDATE SET name = excluded.name, src = excluded.src, ts = excluded.ts", out)
    COLLECTOR.update(dns=f"Router DNS cache: {len(out)} names read", dns_ts=now)


def _rdns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def nf_reverse_dns():
    """Reverse-lookup the busiest remote IPs that still have no name (a few per round, results are remembered)."""
    since = int(time.time()) - 2 * 86400
    with nf_db() as con:
        todo = [r[0] for r in con.execute(
            "SELECT ip FROM nf_hourly WHERE h >= ? AND ip NOT IN (SELECT ip FROM nf_names WHERE name != '' OR ts > ?) "
            "GROUP BY ip ORDER BY SUM(rx + tx) DESC LIMIT 40", (since, int(time.time()) - 7 * 86400))]
    if not todo:
        return
    from concurrent.futures import ThreadPoolExecutor, wait
    pool = ThreadPoolExecutor(max_workers=8)
    lookup = tracing.carry(_rdns)
    futs = {pool.submit(lookup, ip): ip for ip in todo}
    done, _ = wait(futs, timeout=8)
    now = int(time.time())
    rows = [(futs[f], f.result().lower(), "rdns", now) for f in done]
    pool.shutdown(wait=False)
    if rows:
        with nf_db() as con:
            con.executemany("INSERT INTO nf_names (ip, name, src, ts) VALUES (?, ?, ?, ?) "
                            "ON CONFLICT(ip) DO UPDATE SET name = CASE WHEN nf_names.src = 'dns' AND nf_names.name != '' "
                            "THEN nf_names.name ELSE excluded.name END, ts = excluded.ts", rows)


def nf_names_loop():
    time.sleep(20)
    while True:
        tracing.cycle()
        try:
            if get_setting("nf_on", "0") == "1":
                nf_dns_cache()
                nf_reverse_dns()
        except Exception as exc:
            print("NetFlow name lookup error:", exc)
        time.sleep(20)
