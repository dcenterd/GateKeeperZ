#!/usr/bin/env python3
"""GateKeeperZ start script. The program itself is in the gatekeeperz/ folder; options: gatekeeperz/config.py"""
import sys

from gatekeeperz.app import create_app
from gatekeeperz.config import HOST, TLS_DIR, WEB_CERT, WEB_HTTPS, WEB_KEY, WEB_NAMES, WEB_PORT
from gatekeeperz.web.server import CertificateProblem, HttpsServer, self_signed, tls_context
from gatekeeperz.workers import start_workers


def main():
    app = create_app()
    if not WEB_HTTPS:
        start_workers()
        print(f"Dashboard: http://<this-host>:{WEB_PORT}/")
        app.run(host="0.0.0.0", port=WEB_PORT, threaded=True)
        return
    try:
        context = tls_context(WEB_CERT, WEB_KEY) if WEB_CERT else tls_context(*self_signed(TLS_DIR, HOST, WEB_NAMES))
    except CertificateProblem as exc:
        sys.exit(f"HTTPS: {exc}")
    server = HttpsServer("0.0.0.0", WEB_PORT, app, context)
    start_workers()
    print(f"Dashboard: https://<this-host>:{WEB_PORT}/", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
