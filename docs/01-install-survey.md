# 01 · Install survey and network dependencies (static pass)

Client surveyed on 2026-11-28 from a PC (Ubisoft Connect) install at `D:\Games\XDefiant`.
Game files are **not** committed to this repo. Only notes and our own code go here.

## Build identity

| Item | Value |
|---|---|
| `version.txt` | `s02_D6080757_C6080599_S6080701_65_S2_1_CM` (Season 2 era) |
| `XDefiant.exe` PE timestamp | 2024-09-16 21:58 UTC, 76,122,496 bytes, sha256 prefix `1371c9c75a29e931` |
| `upc_r2_loader64.dll` | 750,912 bytes, sha256 prefix `d4b3acf647ac4b9a` |
| `uplay_env` | `prod` |
| `uplay_install.state` | product name `XDefiant`, depot also labelled `XDefiant Server Test Session`, 16 languages |

## Folder layout

| Path | Size | What it is | Relevance |
|---|---|---|---|
| `XDefiant.exe` | 76 MB | Main Snowdrop client, **packed** (see below) | Primary target |
| `XDefiant_BE.exe`, `launcherbe.exe`, `BattlEye/` | ~22 MB | BattlEye bootstrapper (`GameID=xd`, `BasePort=22003`, `MasterPort 22000`) | We launch `XDefiant.exe` directly for offline play and skip BattlEye entirely |
| `upc_r2_loader64.dll` | 0.7 MB | Ubisoft Connect (UPC R2) SDK loader, 102 `UPC_*` exports | Replace with our own stub for the offline sign-in |
| `certs/dev/ssl_remote_cert.pem` | 912 B | Self-signed placeholder cert (OpenSSL default "Internet Widgits" subject, 2020–2030) | Probably a dev or remote-debug cert, not production pinning. Check once the client is unpacked |
| `hunter/sdf/pc/data/sdf.sdftoc` + 403 × `.sdfdata` | ~40 GB | Snowdrop archive table of contents and data | Online config and UI data live in here. The TOC is compressed and needs a Snowdrop SDF reader |
| `hunter/sdf_streaming/` | | Streamed world tiles | Not network-related |
| `uplay_install.manifest`, `uplay_install.state`, `uplay_env` | | Ubisoft Connect install metadata | `uplay_env=prod` might select the backend environment |
| `agcp.dll`, `amd_ags_x64.dll`, `bink2w64.dll`, `dx*` | | Graphics and video middleware | Not network-related |

## Key finding: the executable is packed

All of the normal sections (`.text`, `.rdata`, `.data`, `.pdata`) have **0 bytes on disk**. The real code and data are unpacked at runtime from `.UBX2`, which is about 75 MB at entropy 7.97, and the entry point sits inside `.UBX`. The import table is cut down to one decoy function per DLL. So:

- Static strings from the file on disk show no hostnames, endpoints or CVars. **Endpoint discovery needs a memory dump of the running, unpacked process.**
- The imported DLLs still show what the client relies on at runtime:
  - `WINHTTP.dll`: HTTPS calls to the Ubisoft Services REST API go through WinHTTP.
  - `WS2_32.dll` and `IPHLPAPI.DLL`: raw sockets for game and party traffic.
  - `CRYPT32.dll`, `bcrypt.dll`: certificate handling, a possible pinning point.
  - `VERSION.dll` and `DINPUT8.dll` are **imported directly**, which makes either one a working DLL-proxy load point.
- `upc_r2_loader64.dll` is **not** a static import. The game loads it with `LoadLibraryA` and `GetProcAddress`, so a drop-in replacement with the same exports works.

## Plan for this step from here

1. **UPC stub** (`upc_r2_loader64.dll` replacement): return success from `UPC_Init`/`UPC_ContextCreate`, a fixed user from `UPC_IdGet`/`UPC_NameGet`/`UPC_UserGet`, a fake ticket from `UPC_TicketGet`, and owned products from `UPC_ProductListGet`. This gets the game past the launcher check so it unpacks and keeps running.
2. **Runtime dump**: with the stub in place, launch `XDefiant.exe` directly (no BattlEye), wait for the title screen, then dump the process (e.g. pe-sieve or a small ReadProcessMemory dumper) to get unpacked `.text`/`.rdata`.
3. **Static pass on the dump**: extract the `*.ubi.com` / `ubiservices` hosts, REST paths, application and space IDs, cert-pinning logic, command-line switches and CVars. That becomes `docs/02-endpoint-map.md`.
4. **Logging proxy DLL** (`version.dll`): hook `WinHttpConnect`/`WinHttpOpenRequest`/`getaddrinfo` to log and redirect traffic to `127.0.0.1`, which feeds the mock backend.
