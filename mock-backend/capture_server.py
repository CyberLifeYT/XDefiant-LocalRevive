#!/usr/bin/env python3
"""
XDefiant LocalRevive - capture / mock HTTPS server.

Our injected DLL redirects the Ubisoft backend hosts (public-ubiservices,
public-ws-ubiservices, gaap, ubistatic) to 127.0.0.1. This server listens on
the relevant ports with a self-signed cert (SANs match those hosts) and LOGS
every request line, Host header, path, headers and body so we can learn the
exact login/config flow. It answers 200 with minimal JSON so the client keeps
going as far as it will.

Run it on the PC BEFORE launching the game, leave it up across launches:
    python capture_server.py
Everything is written to capture.log next to this script (and echoed to stdout).
"""
import datetime
import json
import os
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(HERE, "certs", "mock.crt")
KEY = os.path.join(HERE, "certs", "mock.key")
LOG = os.path.join(HERE, "capture.log")
PORTS = [443, 12000]  # ubiservices REST + ws on 443, gaap on 12000

_loglock = threading.Lock()


def log(msg):
    line = f"{datetime.datetime.now().strftime('%H:%M:%S.%f')[:-3]}  {msg}"
    with _loglock:
        print(line, flush=True)
        try:
            with open(LOG, "a", encoding="utf-8", errors="replace") as f:
                f.write(line + "\n")
        except Exception:
            pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "XDefiantMock/0.1"

    def _dump(self):
        host = self.headers.get("Host", "?")
        clen = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(clen) if clen else b""
        log(f">>> {self.command} https://{host}{self.path}")
        for k, v in self.headers.items():
            log(f"      {k}: {v}")
        if body:
            try:
                log(f"    body: {body.decode('utf-8', 'replace')}")
            except Exception:
                log(f"    body ({len(body)} bytes, binary)")
        return host, body

    def _respond(self, code=200, obj=None):
        payload = json.dumps(obj if obj is not None else {}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except Exception:
            pass

    def do_GET(self):
        host, _ = self._dump()
        # The real ubistatic CDN returns 404 for the Battlecat update manifest
        # (Ubisoft removed it). A 404 means "no update to apply, proceed"; a
        # 200 with unparseable JSON makes the client retry forever. Mimic 404.
        if "/updates/" in self.path or self.path.endswith("manifest.json"):
            body = b"<html><h1>Not Found</h1><p>The resource could not be found.</p></html>"
            self.send_response(404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except Exception:
                pass
            return
        self._respond(200, {})

    def do_POST(self):
        host, body = self._dump()
        # Minimal stand-in for the login so the client advances past it.
        if self.path.endswith("/sessions") or "profiles/sessions" in self.path:
            self._respond(200, {
                "platformType": "uplay",
                "ticket": "MOCK_TICKET",
                "twoFactorAuthenticationTicket": None,
                "profileId": "00000000-0000-0000-0000-000000000001",
                "userId": "00000000-0000-0000-0000-000000000001",
                "nameOnPlatform": "LocalPlayer",
                "environment": "Prod",
                "expiration": "2099-01-01T00:00:00.000Z",
                "spaceId": "00000000-0000-0000-0000-000000000000",
                "clientIp": "127.0.0.1",
                "sessionId": "00000000-0000-0000-0000-000000000002",
                "sessionKey": "bW9ja3Nlc3Npb25rZXk=",
                "rememberMeTicket": "MOCK_REMEMBER",
            })
        else:
            self._respond(200, {})

    def do_PUT(self):
        self._dump()
        self._respond(200, {})

    def log_message(self, *a):
        pass  # we do our own logging


def serve(port, ctx):
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    log(f"listening on https://127.0.0.1:{port}")
    try:
        httpd.serve_forever()
    except Exception as e:
        log(f"server on {port} stopped: {e!r}")


def main():
    if not (os.path.exists(CERT) and os.path.exists(KEY)):
        log(f"ERROR: cert/key missing ({CERT}). Copy the certs/ dir next to this script.")
        sys.exit(1)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)

    def sni(sock, name, c):
        if name:
            log(f"TLS SNI: {name}")
    ctx.sni_callback = sni

    log("=== XDefiant LocalRevive capture server starting ===")
    threads = []
    for p in PORTS:
        t = threading.Thread(target=serve, args=(p, ctx), daemon=True)
        t.start()
        threads.append(t)
    log("ready. launch the game now. Ctrl+C to stop.")
    try:
        while True:
            for t in threads:
                t.join(0.5)
    except KeyboardInterrupt:
        log("shutting down.")


if __name__ == "__main__":
    main()
