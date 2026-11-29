#!/usr/bin/env python3
"""
XDefiant LocalRevive - capture / mock HTTPS + WebSocket server (instrumented).

Our injected DLL redirects the Ubisoft backend hosts (*ubiservices.ubi.com,
ubistatic) to 127.0.0.1. This server listens on 443/12000, does TLS with a
self-signed cert, and LOGS every stage. It answers:
  - POST /v3/profiles/sessions            -> ubiservices session object
  - GET  /v2/applications/{id}/parameters -> parameters envelope (app config)
  - GET  /v2/spaces/{id}/parameters       -> parameters envelope (space config,
                                             incl. websocket settings + url)
  - GET  /.../configuration|policies|profiles|populations -> minimal valid JSON
  - WebSocket upgrade (Upgrade: websocket) -> completes the RFC6455 handshake,
    then pushes a connection-id frame (PostLogin's JobInitiateConnection waits
    for a connection id before login is considered complete).
Run on the PC before launching:  python capture_server.py
Logs to capture.log next to this script and to stdout.
"""
import base64, datetime, hashlib, json, os, socket, ssl, struct, threading, uuid
from urllib.parse import urlsplit, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(HERE, "certs", "mock.crt")
KEY = os.path.join(HERE, "certs", "mock.key")
LOG = os.path.join(HERE, "capture.log")
PORTS = [443, 12000]
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"  # RFC 6455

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
        ctx.set_alpn_protocols(["http/1.1"])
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

# ---- identity -------------------------------------------------------------
PROFILE_ID = "00000000-0000-0000-0000-000000000001"
SPACE_ID   = "6b3f273e-3b1f-4f2a-9d4e-000000000001"
SESSION_ID = "00000000-0000-0000-0000-000000000002"

# WebSocket URL the client should use for the notification connection. Uses the
# real ubiservices ws host, which the DLL redirects to 127.0.0.1:443 (this
# server). wss:// so it goes over our TLS.
WS_URL = "wss://public-ws-ubiservices.ubi.com/v1/profiles/me/connections"

def _ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond:06d}0Z"

def session_json():
    now = datetime.datetime.now(datetime.timezone.utc)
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
    """ubiservices parameters envelope: {"parameters": {<group>: {"fields":{..},
    "relatedPopulation": null}, ...}}. Echo every requested group. Seed the
    websocket/url/maintenance groups so PostLogin can find a connection URL."""
    q = parse_qs(urlsplit(path).query)
    groups = []
    for g in q.get("parameterGroups", []):
        groups += [x for x in g.split(",") if x]
    if not groups:
        groups = ["us-staging"]

    # URL templates (several likely key spellings -> our ws url). Pointing at the
    # real ws host which the DLL redirects to us.
    url_fields = {
        "websocket": WS_URL,
        "webSocket": WS_URL,
        "websocketUrl": WS_URL,
        "webSocketUrl": WS_URL,
        "connectionUrl": WS_URL,
        "notificationUrl": WS_URL,
        "notifications": WS_URL,
        "connection": WS_URL,
        "realtime": WS_URL,
    }
    seeds = {
        "us-sdkClientUrls": url_fields,
        "us-sdkClientSettingsWebSocketGame": {"url": WS_URL, "webSocketUrl": WS_URL, "enabled": True},
        "us-sdkClientSettingsWebSocketInternal": {"url": WS_URL, "webSocketUrl": WS_URL, "enabled": True},
        "us-sdkClientNotificationsGame": {"url": WS_URL, "webSocketUrl": WS_URL},
        "us-sdkClientNotificationsInternal": {"url": WS_URL, "webSocketUrl": WS_URL},
        "battlecat-serverMaintenanceStatus": {
            "isInMaintenance": False, "maintenanceStatus": "none",
            "status": "available", "inMaintenance": False,
        },
        "battlecat-serverEnvironmentSettings": {
            "serverEnvironment": "prod", "environment": "prod",
        },
        "us-staging": {"spaceId": SPACE_ID},
    }
    params = {}
    for g in groups:
        params[g] = {"fields": seeds.get(g, {}), "relatedPopulation": None}
    return json.dumps({"parameters": params}).encode()

# ---- WebSocket (RFC 6455) server side -------------------------------------
def ws_accept_key(client_key):
    h = hashlib.sha1((client_key + WS_GUID).encode()).digest()
    return base64.b64encode(h).decode()

def ws_frame(payload, opcode=0x1):
    """Build an unmasked server frame. opcode 0x1=text, 0x8=close, 0xA=pong."""
    if isinstance(payload, str):
        payload = payload.encode()
    b = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        b.append(n)
    elif n < 65536:
        b.append(126); b += struct.pack(">H", n)
    else:
        b.append(127); b += struct.pack(">Q", n)
    b += payload
    return bytes(b)

def ws_read_frame(tls):
    """Read one client frame -> (opcode, payload bytes) or (None, None)."""
    hdr = _recv_exact(tls, 2)
    if not hdr:
        return None, None
    b0, b1 = hdr[0], hdr[1]
    opcode = b0 & 0x0f
    masked = b1 & 0x80
    ln = b1 & 0x7f
    if ln == 126:
        ln = struct.unpack(">H", _recv_exact(tls, 2))[0]
    elif ln == 127:
        ln = struct.unpack(">Q", _recv_exact(tls, 8))[0]
    mask = _recv_exact(tls, 4) if masked else b"\x00\x00\x00\x00"
    data = _recv_exact(tls, ln) if ln else b""
    if masked and data:
        data = bytes(data[i] ^ mask[i % 4] for i in range(len(data)))
    return opcode, data

def _recv_exact(tls, n):
    buf = b""
    while len(buf) < n:
        try:
            chunk = tls.recv(n - len(buf))
        except Exception:
            return None
        if not chunk:
            return None
        buf += chunk
    return buf

def handle_websocket(tls, peer, key, path):
    accept = ws_accept_key(key)
    resp = ("HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n")
    tls.sendall(resp.encode())
    conn_id = str(uuid.uuid4())
    log(f"    WS upgraded {peer} path={path} -> sending connectionId {conn_id}")
    # Push a connection-id message. Exact schema unknown; send a few plausible
    # shapes so JobInitiateConnection::waitForConnectionId can match one.
    for payload in (
        json.dumps({"connectionId": conn_id, "spaceId": SPACE_ID}),
        json.dumps({"type": "connection", "connectionId": conn_id}),
        json.dumps({"connection": {"id": conn_id}}),
    ):
        try:
            tls.sendall(ws_frame(payload))
            log(f"    WS -> {payload}")
        except Exception as e:
            log(f"    WS send error {peer}: {e!r}"); return
    # Serve: echo nothing, answer pings, log client frames.
    tls.settimeout(120)
    while True:
        op, data = ws_read_frame(tls)
        if op is None:
            log(f"    WS closed by {peer}"); return
        if op == 0x8:
            log(f"    WS client close {peer}");
            try: tls.sendall(ws_frame(b"", 0x8))
            except Exception: pass
            return
        if op == 0x9:  # ping -> pong
            try: tls.sendall(ws_frame(data, 0xA))
            except Exception: return
            continue
        if op in (0x1, 0x2):
            log(f"    WS <- {data[:400]!r}")

def handle(conn, addr, ctx):
    peer = f"{addr[0]}:{addr[1]}"
    try:
        tls = ctx.wrap_socket(conn, server_side=True)
    except ssl.SSLError as e:
        log(f"<<< TLS HANDSHAKE FAILED from {peer}: {e}")
        try: conn.close()
        except Exception: pass
        return
    except Exception as e:
        log(f"<<< socket error {peer}: {e!r}")
        return
    try:
        alpn = tls.selected_alpn_protocol()
        log(f"    TLS OK {peer} alpn={alpn} ver={tls.version()}")
        tls.settimeout(30)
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
        method, path = (req.split(" ") + ["", ""])[:2]
        # WebSocket upgrade?
        if hdrs.get("upgrade", "").lower() == "websocket" and "sec-websocket-key" in hdrs:
            log(f"    *** WEBSOCKET UPGRADE REQUEST on {path} ***")
            handle_websocket(tls, peer, hdrs["sec-websocket-key"], path)
            return
        clen = int(hdrs.get("content-length", 0) or 0)
        body = rest
        while len(body) < clen:
            chunk = tls.recv(4096)
            if not chunk: break
            body += chunk
        if body:
            log(f"    body: {body[:2000].decode('utf-8','replace')}")
        pl = path.lower()
        if "/updates/" in path or path.endswith("manifest.json"):
            resp = http_response("404 Not Found", "text/html",
                                 b"<html><h1>Not Found</h1></html>")
        elif "/parameters" in pl:
            body_out = parameters_json(path)
            log(f"    -> parameters ({len(body_out)} bytes): {body_out[:300].decode('utf-8','replace')}")
            resp = http_response("200 OK", "application/json", body_out)
        elif "session" in pl:
            resp = http_response("200 OK", "application/json", session_json())
        elif "/configuration" in pl:
            resp = http_response("200 OK", "application/json",
                                 json.dumps({"configuration": {}}).encode())
        elif "/policies" in pl:
            resp = http_response("200 OK", "application/json",
                                 json.dumps({"policies": []}).encode())
        elif "/profiles" in pl:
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
    log("=== XDefiant LocalRevive capture server (ws build) ===")
    for p in PORTS:
        threading.Thread(target=serve, args=(p, ctx), daemon=True).start()
    log("ready. launch the game now. Ctrl+C to stop.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        log("shutting down.")

if __name__ == "__main__":
    main()
