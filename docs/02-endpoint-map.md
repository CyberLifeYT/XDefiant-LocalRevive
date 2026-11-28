# 02 · Network dependency & endpoint map

Produced 2026-11-28 from an in-process memory scan of a running, unpacked
`XDefiant.exe` (build `s02_D6080757`, Season 2). The scan covered ~1.52 GB of
committed memory and was taken at the moment the client faults during startup.
Method: the UPC stub (see `upc-stub/`) runs inside the game, catches the crash
with a vectored exception handler, and harvests strings at the fault point.

> These are observations from one client build's memory. Full URL paths and the
> exact application/space IDs are assembled at runtime and need a disassembly
> pass on the unpacked image to pin down precisely; what is below is confirmed
> by string evidence.

## 1. Backend hosts (Ubisoft Services / "ubiservices")

The online layer is Ubisoft's standard **ubiservices** client SDK, not a
game-specific stack. Confirmed hosts:

| Host | Role |
|---|---|
| `public-ubiservices.ubi.com` | **Primary REST API** — auth, profile, catalog, inventory, etc. |
| `public-ws-ubiservices.ubi.com` | WebSocket — notifications, party, online status |
| `gaap.ubiservices.ubi.com:12000` | GAAP — geo/account routing (`https://gaap.ubiservices.ubi.com:12000/{version}`) |
| `public-ubiservices.ubisoft.cn` | China region variant |
| `savatars.ubisoft.com` | Avatar images |
| `club.ubi.com` | Ubisoft Club / Connect |

All of these must resolve to our mock backend (step 2 of the project plan),
either by hosts-file/DNS redirect to `127.0.0.1` or by a proxy DLL.

## 2. Service modules the client expects

From `ubiservices/client-sdk/private/ubiservices/services/*Client.cpp` strings,
the client links these services (each a REST area under the primary host):

```
battlepass   blocklist   catalog    entity      friend      http
localization moderation  news       notification/connection  parameters
party        playerConsentsNext      playerInventory          playerOnlineStatus
playerPreferences        playerPrivilegesNext    populations  profile
user         websocket
```

The mock backend needs, at minimum, the ones on the critical path to the menu:
**user/profile (login), parameters (feature switches / online config), entity,
playerPrivileges, populations, and the websocket connection handshake.** The
rest can return empty-but-valid payloads initially.

## 3. Authentication model

Standard Ubisoft Services ticket auth. HTTP headers seen in memory:

| Header | Purpose |
|---|---|
| `Ubi-AppId` | Application GUID identifying XDefiant (exact value TBD by disasm) |
| `Ubi-Key` | API key for app-level calls |
| `Authorization: Ubi_v1 t=<ticket>` | Session ticket after login |
| `Ubi-SessionId` | Session identifier |
| `Ubi-Signature` | Request signature |
| `Ubi-RequestedPlatformType` | `uplay` / platform |
| `Ubi-LocaleCode`, `Ubi-Market` | Localisation / store region |
| `rememberMeTicket` | Persistent re-login token |
| `Ubi-Mock` | **Present in the client** — a mock/test switch worth investigating |

Login flow (standard for this SDK): `POST https://public-ubiservices.ubi.com/v3/profiles/sessions`
with `Ubi-AppId` + basic/platform credentials, returns a `ticket`, `sessionId`,
`profileId`, `rememberMeTicket`. The mock backend mints these locally.

## 4. Transport, TLS and certificate validation

- HTTPS via **WinHTTP** (`WINHTTP.dll` imported) and an **OpenSSL** path
  (`openSSLCertificateValidator.cpp`, `openSSLMessageDigest.cpp`). Two TLS
  stacks: WinHTTP for some calls, OpenSSL for the ubiservices SDK.
- `openSSLCertificateValidator.cpp` is the **certificate-validation / likely
  pinning** point. Whether it pins a specific CA or accepts the system store is
  the key question for step 2; if it pins, the proxy DLL must relax it (or we
  supply a cert the client trusts). The `certs/dev/ssl_remote_cert.pem` in the
  install (self-signed "Internet Widgits") hints a dev-cert path may exist.
- Raw game/party traffic uses Winsock (`WS2_32`) + `IPHLPAPI`. `dns_endpoint.cpp`
  handles name resolution — a redirect hook point.

## 5. Offline-mode and environment hooks (promising leads)

Strings that suggest the client already has an offline/degraded path we may be
able to steer into rather than fully emulating the backend:

- `UplayPcIsInOfflineMode`, `FrontendLocalizationLine_UplayPcIsInOfflineMode`,
  `IsOfflineFilesEnabled` — the client knows an "Uplay offline mode".
- `GetServerEnvironment`, `CflSetupAuthEnvironment`,
  `CrossContainerAuthHelperConfigureHost` — an environment/host selection layer
  (prod vs dev). `uplay_env` on disk = `prod`.
- `TerminateSessionOnConfigurationUpdateMismatchSpaceId` — the client will kill
  its session if an online **configuration** fetch mismatches; the parameters/
  config service must return something it accepts.

## 6. Launch arguments & CVars of interest

Candidate game launch args seen in memory (need confirmation by disasm; many
`-Auth*` strings are from Windows SSPI DLLs, not the game):

- `-Dedicated` — strong candidate for a dedicated-server / headless host mode.
- `-Login`, `-OnlineAccess` — auth/online toggles.

Session/matchmaking CVar families: `Session.Open/StartAsync/StartWithModeAsync/
StopAsync`, `matchmaking.*`, `party.*`. These drive the match lifecycle and are
the levers for step 4 (local match).

## 7. Why the client exits at startup (crash analysis)

The client faults ~1 second after `UPC_InstallLanguageGet_Extended`:

```
EXCEPTION code=0xC0000005 (access violation, read)
  faulting instruction: XDefiant.exe + ~0x9.6M
  accessed address:     0x0000000009610FD3   (small, base-relative)
```

The accessed address is a small, base-relative value — classic sign of
dereferencing a field off a **near-null / uninitialised pointer**. Our first-cut
stub returns `UPC_Result_Ok` from the `UPC_*Get` functions **without filling
their out-parameters**, so the client reads an uninitialised UPC result and
crashes in its own code.

**Implication:** implementing valid out-parameters for the handful of called UPC
getters (`ApplicationIdGet`, `InstallChunkListGet`, `InstallLanguageGet_Extended`,
and the login getters `TicketGet`/`UserGet`/`NameGet`/`IdGet` that come next)
will stop the crash and let the client proceed to the network phase — where it
will then try to reach the hosts in §1. That is the boundary between step 1
(done) and step 2 (redirect + mock backend) of the project plan.

## Next steps

1. **Reconstruct UPC SDK signatures** (public `upc.h`) and implement the called
   getters so the client survives init and attempts its first HTTPS call.
2. **Logging proxy** (`version.dll`) hooking WinHTTP + OpenSSL + `getaddrinfo`
   to capture the exact URLs, paths and request bodies live — turning §1–§3
   from inferred into exact.
3. Stand up the **mock backend** answering `public-ubiservices.ubi.com` for the
   critical-path services, and decide the TLS approach once §4 pinning is known.
