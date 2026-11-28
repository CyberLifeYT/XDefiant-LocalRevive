#!/usr/bin/env python3
"""
XDefiant LocalRevive - capture / mock HTTPS server (instrumented).

Our injected DLL redirects the Ubisoft backend hosts to 127.0.0.1. This server
listens on the relevant ports, does TLS with a self-signed cert (SANs match the
hosts), and LOGS every stage: TCP connect, TLS handshake result (incl. the exact
error if the client rejects our cert = pinning), negotiated ALPN, then the HTTP
request. Answers 200/404 so the client proceeds. Run on the PC before launching:
    python capture_server.py
Logs to capture.log next to this script and to stdout.
"""
import datetime, json, os, socket, ssl, threading

HERE = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(HERE, "certs", "mock.crt")
KEY = os.path.join(HERE, "certs", "mock.key")
LOG = os.path.join(HERE, "capture.log")
PORTS = [443, 12000]

_lock = threading.Lock()
def log(msg):
    line = f"{datetime.datetime.now().strftime('%H:%M:%S.%f')[:-3]}  {msg}"
    with _lock:
        print(line, flush=True)
        try:
            with open(LOG, "a", encoding="utf-8", errors="replace") as f:
                f.write(line + "\n")
        except Exception:
            pass

def make_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    try:
        ctx.set_alpn_protocols(["http/1.1"])  # avoid accidental h2
    except Exception:
        pass
    def sni(sock, name, c):
        if name:
            log(f"    TLS SNI: {name}")
    ctx.sni_callback = sni
    return ctx

def http_response(code, ctype, body):
    return (f"HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body

SESSION_JSON = json.dumps({
    "platformType": "uplay", "ticket": "MOCK_TICKET",
    "twoFactorAuthenticationTicket": None,
    "profileId": "00000000-0000-0000-0000-000000000001",
    "userId": "00000000-0000-0000-0000-000000000001",
    "nameOnPlatform": "LocalPlayer", "environment": "Prod",
    "expiration": "2099-01-01T00:00:00.000Z",
    "spaceId": "00000000-0000-0000-0000-000000000000",
    "sessionId": "00000000-0000-0000-0000-000000000002",
    "sessionKey": "bW9ja3Nlc3Npb25rZXk=", "rememberMeTicket": "MOCK_REMEMBER",
}).encode()

def handle(conn, addr, ctx):
    peer = f"{addr[0]}:{addr[1]}"
    try:
        tls = ctx.wrap_socket(conn, server_side=True)
    except ssl.SSLError as e:
        log(f"<<< TLS HANDSHAKE FAILED from {peer}: {e}")   # client rejected our cert?
        try: conn.close()
        except Exception: pass
        return
    except Exception as e:
        log(f"<<< socket error {peer}: {e!r}")
        return
    try:
        alpn = tls.selected_alpn_protocol()
        log(f"    TLS OK {peer} alpn={alpn} ver={tls.version()}")
        tls.settimeout(10)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = tls.recv(4096)
            if not chunk: break
            data += chunk
            if len(data) > 65536: break
        if not data:
            log(f"    (no HTTP bytes from {peer} - connected then closed)")
            tls.close(); return
        head, _, rest = data.partition(b"\r\n\r\n")
        lines = head.decode("latin1").split("\r\n")
        req = lines[0]
        log(f">>> {req}")
        hdrs = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1); hdrs[k.strip().lower()] = v.strip()
                log(f"      {ln}")
        clen = int(hdrs.get("content-length", 0) or 0)
        body = rest
        while len(body) < clen:
            chunk = tls.recv(4096)
            if not chunk: break
            body += chunk
        if body:
            log(f"    body: {body[:2000].decode('utf-8','replace')}")
        # respond
        method, path = (req.split(" ") + ["", ""])[:2]
        if "/updates/" in path or path.endswith("manifest.json"):
            resp = http_response("404 Not Found", "text/html",
                                 b"<html><h1>Not Found</h1></html>")
        elif "sessions" in path:
            resp = http_response("200 OK", "application/json", SESSION_JSON)
        else:
            resp = http_response("200 OK", "application/json", b"{}")
        tls.sendall(resp)
    except Exception as e:
        log(f"    http error {peer}: {e!r}")
    finally:
        try: tls.close()
        except Exception: pass

def serve(port, ctx):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port)); s.listen(50)
    log(f"listening on https://127.0.0.1:{port}")
    while True:
        conn, addr = s.accept()
        threading.Thread(target=handle, args=(conn, addr, ctx), daemon=True).start()

def main():
    if not (os.path.exists(CERT) and os.path.exists(KEY)):
        log(f"ERROR: cert/key missing ({CERT})"); return
    ctx = make_ctx()
    log("=== XDefiant LocalRevive capture server (instrumented) ===")
    for p in PORTS:
        threading.Thread(target=serve, args=(p, ctx), daemon=True).start()
    log("ready. launch the game now. Ctrl+C to stop.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        log("shutting down.")

if __name__ == "__main__":
    main()
