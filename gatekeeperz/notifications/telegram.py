"""Telegram client and the outgoing message queue."""
import http.client
import json
import queue
import secrets
import socket
import time
import urllib.error
import urllib.parse
import urllib.request

from gatekeeperz import tracing
from gatekeeperz.config import TG_API
from gatekeeperz.core.settings import cfg_all

NOTIFY_Q = queue.Queue()
_last_ip = {}                               # (host, port) -> the address that worked last


def _connect(address, *args, **kwargs):
    """socket.create_connection, but when the name cannot be looked up the last working address is used:
    an alert about failing DNS must not need DNS. The certificate is still checked against the name."""
    try:
        s = socket.create_connection(address, *args, **kwargs)
    except socket.gaierror:
        if address not in _last_ip:
            raise
        return socket.create_connection((_last_ip[address], address[1]), *args, **kwargs)
    _last_ip[address] = s.getpeername()[0]
    return s


class _Http(http.client.HTTPConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _connect


class _Https(http.client.HTTPSConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _connect


class _HttpHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_Http, req)


class _HttpsHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_Https, req)


_opener = urllib.request.build_opener(_HttpHandler, _HttpsHandler)


def _photo_form(text, chat, photo):
    """The upload form of sendPhoto. Returns (content type, body)."""
    mark = secrets.token_hex(16)
    parts = [f'--{mark}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
             for k, v in (("chat_id", chat), ("parse_mode", "HTML"), ("caption", text))]
    parts += [f'--{mark}\r\nContent-Disposition: form-data; name="photo"; filename="chart.png"\r\nContent-Type: image/png\r\n\r\n'.encode(),
              photo, f"\r\n--{mark}--\r\n".encode()]
    return f"multipart/form-data; boundary={mark}", b"".join(parts)


def tg_send(text, token, chat, photo=None):
    """Send one Telegram message, or a PNG picture with the text under it (Telegram allows 1024 characters there).
    Returns (ok, error text)."""
    if photo:
        method, (kind, data) = "sendPhoto", _photo_form(text, chat, photo)
    else:
        method, kind = "sendMessage", "application/json"
        data = json.dumps({"chat_id": chat, "text": text[:4000], "parse_mode": "HTML", "disable_web_page_preview": True}).encode()
    req = urllib.request.Request(f"{TG_API}/bot{token}/{method}", data=data, headers={"Content-Type": kind})
    try:
        with _opener.open(req, timeout=30 if photo else 10) as r:
            return json.load(r).get("ok", False), ""
    except urllib.error.HTTPError as e:
        try:
            return False, json.load(e).get("description", f"HTTP {e.code}")
        except Exception:
            return False, f"HTTP {e.code}"
    except Exception as e:
        return False, str(e)


def notify(text, photo=None):
    c = cfg_all()
    if c["tg_token"] and c["tg_chat"]:
        NOTIFY_Q.put((text, photo) if photo else text)


def notifier():
    """Sends queued messages in the background so a slow Telegram never blocks polling."""
    u = urllib.parse.urlsplit(TG_API)
    if cfg_all()["tg_token"]:
        try:                                # learn the address now, in case the first message is about failing DNS
            _connect((u.hostname, u.port or (443 if u.scheme == "https" else 80)), 10).close()
        except OSError:
            pass
    while True:
        item = NOTIFY_Q.get()
        text, photo = item if isinstance(item, tuple) else (item, None)
        tracing.cycle()
        c = cfg_all()
        for attempt in range(3):
            # the last try goes without the picture: the text matters more
            ok, err = tg_send(text, c["tg_token"], c["tg_chat"], photo if attempt < 2 else None)
            if ok:
                break
            print("Telegram send failed:", err)
            time.sleep(5 * (attempt + 1))


class TgConn:
    """One kept-alive connection to the Telegram API, so each check skips the HTTPS handshake
    (that handshake, mostly the certificate, is the bulk of the traffic of an idle check)."""

    def __init__(self):
        u = urllib.parse.urlsplit(TG_API)
        self.secure, self.host, self.port = u.scheme == "https", u.hostname, u.port
        self.prefix = u.path.rstrip("/")
        self.conn = None

    def close(self):
        if self.conn:
            self.conn.close()
            self.conn = None

    def call(self, token, method, payload, timeout):
        """POST one API call. Returns (HTTP status, parsed JSON). Reconnects once if Telegram
        closed the idle connection in the meantime."""
        body = json.dumps(payload).encode()
        for attempt in (1, 2):
            if self.conn is None:
                cls = _Https if self.secure else _Http
                self.conn = cls(self.host, self.port, timeout=timeout)
            self.conn.timeout = timeout
            if self.conn.sock:
                self.conn.sock.settimeout(timeout)
            try:
                self.conn.request("POST", f"{self.prefix}/bot{token}/{method}", body,
                                  {"Content-Type": "application/json", "Connection": "keep-alive"})
                r = self.conn.getresponse()
                data = r.read()                 # read it all, or the connection can't be reused
                if r.getheader("Connection", "").lower() == "close":
                    self.close()
                return r.status, json.loads(data or b"{}")
            except (http.client.RemoteDisconnected, http.client.CannotSendRequest,
                    BrokenPipeError, ConnectionResetError) as exc:
                self.close()
                if attempt == 2:
                    raise exc
            except Exception:
                self.close()
                raise
