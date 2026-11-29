# 04 · The online gate is a "wait for login" state machine

From the unpacked image dump (`xdefiant_unpacked.bin`, base `0x7ff63cea0000`,
.text+.rdata). The frontend's online gate is **data-driven**, not a single code
check, so the way past it is to make the client's network login actually
succeed — not to patch one branch.

## Evidence

Frontend state-machine node names found in `.rdata`:

```
ubiservices.handlestate_waitforlogin.01 … .06   <- waits for login to complete
ubiservices.forcerelogin.01
ubiservices.changestate.01
OnEnterFrontendShowUbiservicesEventWarning       <- the BRAVO-02 dialog action
HasUbiservicesConnection, HasValidUbiservicesEntity   <- gate predicates
```

The client literally sits in `waitforlogin`, polling predicates like
`HasUbiservicesConnection`. When login never completes (no backend), it times
out, runs `ShowUbiservicesEventWarning`, and tears down Connect (`UPC_Uninit`).

## Transport confirmed

`getaddrinfo` and `WSAConnect` are in the image: the ubiservices SDK resolves
host names and opens **raw sockets** (OpenSSL over Winsock), not WinHTTP, for
its REST/login calls. So redirection must happen at the DNS/socket layer, and
TLS is terminated by OpenSSL inside the client (the `openSSLCertificateValidator`
seen earlier is the pinning question).

## What actually unlocks the menu

Make `ubiservices` login complete against a local stand-in:

1. **See the traffic.** Capture the exact hosts/paths/bodies the client requests
   during `waitforlogin`. Two viable ways:
   - In-process API hooks on `getaddrinfo` / `WSAConnect` / `send` (needs inline
     hooking since the client's imports are packed/resolved at runtime — e.g.
     via a small MinHook-based `version.dll` proxy). Logs targets before TLS.
   - Redirect the `*.ubi.com` hosts to `127.0.0.1` (hosts file) into a local
     TLS server / mitmproxy (already installed on the dev PC) and read its log.
2. **Answer the login flow.** Stand up the mock backend: `POST /v3/profiles/
   sessions` → `{ticket, sessionId, profileId, rememberMeTicket}`, then the
   `parameters`/`entity`/`populations` calls the `waitforlogin` steps check.
3. **Solve TLS.** Either install our CA into the client's trust path or neutralise
   the OpenSSL cert check so the client accepts the local server's certificate.

Once `HasUbiservicesConnection` / login succeed, the warning state should not be
entered and the client should advance out of `waitforlogin`.

## Keep the UPC stub as-is

The UPC stub's job (let the game boot and keep Connect nominally present) is
done. The remaining work is the network/backend layer above.
