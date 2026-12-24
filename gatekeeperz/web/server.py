"""The web server: HTTPS and HTTP on one port.

A browser that comes in with http:// is sent to the https:// address, so old bookmarks keep working. The secure
handshake runs in the thread of each connection: a client that connects and then stalls cannot block the others
(app.run(ssl_context=...) does it in the accept loop).

Certificate: WEB_CERT / WEB_KEY when set, otherwise a self-signed one made here with the `openssl` command.
"""
import ipaddress
import os
import re
import socket
import ssl
import subprocess
from pathlib import Path

from werkzeug.serving import ThreadedWSGIServer

HANDSHAKE_SECONDS = 10
CERT_DAYS = 825                  # the longest lifetime Apple devices accept
RENEW_DAYS = 60                  # a certificate this close to its end is replaced at start-up
_HOST = re.compile(r"[A-Za-z0-9._-]+(:\d{1,5})?|\[[0-9A-Fa-f:.]+\](:\d{1,5})?")


class CertificateProblem(Exception):
    pass


def _own_names(router, extra):
    """Every name and address people may type to reach this machine."""
    host = socket.gethostname().split(".")[0]
    names = ["localhost", "127.0.0.1", host, host + ".local"]
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:       # sends nothing; shows which own address faces the router
            s.connect((router, 9))
            names.append(s.getsockname()[0])
    except OSError:
        pass
    return list(dict.fromkeys(names + [n for n in re.split(r"[,\s]+", extra) if n]))


def _alt_name(name):
    try:
        return f"IP:{ipaddress.ip_address(name)}"
    except ValueError:
        if not re.fullmatch(r"[A-Za-z0-9*._-]+", name):
            raise CertificateProblem(f"WEB_NAMES: {name!r} is not a host name or IP address") from None
        return f"DNS:{name}"


def _openssl(*args):
    try:
        return subprocess.run(["openssl", *args], capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        raise CertificateProblem("the `openssl` command is missing: install the openssl package, set WEB_CERT and WEB_KEY, "
                                 "or set WEB_HTTPS=0 to use plain HTTP") from None


def self_signed(folder, router="192.168.88.1", extra=""):
    """Paths of the self-signed certificate and key in `folder`; made on first use and when it is about to expire."""
    folder = Path(folder)
    cert, key = folder / "cert.pem", folder / "key.pem"
    if cert.exists() and key.exists() and _openssl("x509", "-in", str(cert), "-noout", "-checkend", str(RENEW_DAYS * 86400)).returncode == 0:
        return cert, key
    alt = ",".join(_alt_name(n) for n in _own_names(router, extra))
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    new_cert, new_key = folder / "cert.new", folder / "key.new"
    new_key.unlink(missing_ok=True)
    os.close(os.open(new_key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))    # private before anything is written to it
    r = _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256", "-days", str(CERT_DAYS),
                 "-subj", "/CN=GateKeeperZ", "-addext", "subjectAltName=" + alt, "-addext", "extendedKeyUsage=serverAuth",
                 "-keyout", str(new_key), "-out", str(new_cert))
    if r.returncode:
        raise CertificateProblem("openssl could not make a certificate: " + r.stderr.strip()[-300:])
    new_key.replace(key)
    new_cert.replace(cert)
    print(f"Made a new self-signed certificate in {folder} for {alt}", flush=True)
    return cert, key


def tls_context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.load_cert_chain(cert, key)
    except (OSError, ssl.SSLError) as exc:
        raise CertificateProblem(f"cannot use certificate {cert} with key {key}: {exc}") from exc
    return ctx


class HttpsServer(ThreadedWSGIServer):
    def __init__(self, host, port, app, context):
        super().__init__(host, port, app)
        self.ssl_context = context                                         # tells the request handler that the scheme is https

    def finish_request(self, request, client_address):                     # runs in the connection's own thread
        try:
            request.settimeout(HANDSHAKE_SECONDS)
            first = request.recv(1, socket.MSG_PEEK)
            if not first:
                return
            if first != b"\x16":                                           # 0x16 opens every TLS connection; anything else is plain HTTP
                self._to_https(request)
                return
            secure = self.ssl_context.wrap_socket(request, server_side=True)
        except OSError:                                                    # hung up, too slow, or the browser refused the certificate
            return
        try:
            secure.settimeout(None)
            super().finish_request(secure, client_address)
        finally:
            self.shutdown_request(secure)

    @staticmethod
    def _to_https(request):
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 16384:
            more = request.recv(4096)
            if not more:
                break
            data += more
        lines = data.decode("latin-1").split("\r\n")
        start = lines[0].split(" ")
        host = next((ln[5:].strip() for ln in lines[1:] if ln[:5].lower() == "host:"), "")
        path = start[1] if len(start) == 3 else "/"
        if not _HOST.fullmatch(host) or not re.fullmatch(r"/[!-~]*", path):
            request.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        # 307 is not remembered by browsers, so switching HTTPS off again does not strand anyone
        request.sendall(f"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://{host}{path}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode("latin-1"))
