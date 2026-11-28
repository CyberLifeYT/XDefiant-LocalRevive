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
from urllib.parse import urlsplit, parse_qs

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

# Fixed identity for our local player. The spaceId is echoed back to the client
# and reused by the space-parameters call, so keep it stable (non-zero).
PROFILE_ID = "00000000-0000-0000-0000-000000000001"
SPACE_ID   = "6b3f273e-3b1f-4f2a-9d4e-000000000001"  # XDefiant battlecat space (mock)
SESSION_ID = "00000000-0000-0000-0000-000000000002"

def _ts(dt):
    # ubiservices timestamp style: 7 fractional digits + Z, e.g. 2020-07-24T21:15:48.7337442Z
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond:06d}0Z"

def session_json():
    now = datetime.datetime.utcnow()
    exp = now + datetime.timedelta(days=3650)
    return json.dumps({
        "platformType": "uplay",
        "ticket": "MOCK_TICKET",
        "twoFactorAuthenticationTicket": None,
        "profileId": PROFILE_ID,
        "userId": PROFILE_ID,
        "nameOnPlatform": "LocalPlayer",
        "environment": "Prod",
        "expiration": _ts(exp),
        "spaceId": SPACE_ID,
        "clientIp": "127.0.0.1",
        "clientIpCountry": "US",
        "serverTime": _ts(now),
        "sessionId": SESSION_ID,
        "sessionKey": "bW9ja3Nlc3Npb25rZXk=",
        "rememberMeTicket": "MOCK_REMEMBER",
    }).encode()

def parameters_json(path):
    """Build the ubiservices parameters envelope, echoing back every group the
    client asked for in ?parameterGroups=... Each group is {"fields":{..},
    "relatedPopulation":null}. We seed a few known-critical groups with sensible
    values and leave the rest with empty fields so the client's parser accepts
    the shape; its next parse error (if any) will name the specific fields it
    still needs."""
    q = parse_qs(urlsplit(path).query)
    groups = []
    for g in q.get("parameterGroups", []):
        groups += [x for x in g.split(",") if x]
    if not groups:
        groups = ["us-staging"]
    # Feature switches (us-sdkClientFeaturesSwitches). Switch IDs confirmed in the
    # binary: createSession, websocket, notifications, notificationDynamicUpdate,
    # telemetry, populations, presence, playCasual, primaryStore, secondaryStore,
    # keyService. We KEEP createSession on (off => "Session invalidated") and turn
    # OFF the live services whose jobs stall login offline. Each value is given in
    # several shapes (bool + {enabled} + env-keyed) so whichever the parser reads
    # takes effect.
    def sw(on):
        return {"enabled": on, "value": on, "Standard": on, "state": on}
    feature_switches = {
        "createSession": sw(True),
        "websocket": sw(False),
        "notifications": sw(False),
        "notificationDynamicUpdate": sw(False),
        "telemetry": sw(False),
        "populations": sw(False),
        "presence": sw(False),
        "playCasual": sw(True),
        "primaryStore": sw(False),
        "secondaryStore": sw(False),
        "keyService": sw(False),
    }
    # per-group field seeds (best-effort; refined from the engine log / parse errors)
    seeds = {
        "us-sdkClientFeaturesSwitches": feature_switches,
        "battlecat-serverMaintenanceStatus": {
            "isInMaintenance": False,
            "maintenanceStatus": "none",
            "status": "available",
            "inMaintenance": False,
        },
        "battlecat-serverEnvironmentSettings": {
            "serverEnvironment": "prod",
            "environment": "prod",
        },
        "us-staging": {"spaceId": SPACE_ID},
    }
    params = {}
    for g in groups:
        params[g] = {"fields": seeds.get(g, {}), "relatedPopulation": None}
    return json.dumps({"parameters": params}).encode()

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
        pl = path.lower()
        if "/updates/" in path or path.endswith("manifest.json"):
            resp = http_response("404 Not Found", "text/html",
                                 b"<html><h1>Not Found</h1></html>")
        elif "/parameters" in pl:
            body_out = parameters_json(path)
            log(f"    -> parameters ({len(body_out)} bytes): {body_out[:400].decode('utf-8','replace')}")
            resp = http_response("200 OK", "application/json", body_out)
        elif "session" in pl:        # /v3/profiles/session(s)
            resp = http_response("200 OK", "application/json", session_json())
        elif pl.endswith("/configuration") or "/configuration" in pl:
            # application configuration; unknown schema -> minimal object
            resp = http_response("200 OK", "application/json",
                                 json.dumps({"configuration": {}}).encode())
        elif "/policies" in pl:
            resp = http_response("200 OK", "application/json",
                                 json.dumps({"policies": []}).encode())
        elif "/profiles" in pl:
            # profile lookup: return our single local profile
            resp = http_response("200 OK", "application/json", json.dumps({
                "profiles": [{
                    "profileId": PROFILE_ID, "userId": PROFILE_ID,
                    "platformType": "uplay", "idOnPlatform": PROFILE_ID,
                    "nameOnPlatform": "LocalPlayer",
                }]
            }).encode())
        elif "/populations" in pl:
            resp = http_response("200 OK", "application/json",
                                 json.dumps({"populations": []}).encode())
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
