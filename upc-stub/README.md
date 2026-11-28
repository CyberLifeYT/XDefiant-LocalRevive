# UPC stub — Ubisoft Connect offline shim

A drop-in replacement for `upc_r2_loader64.dll` that lets `XDefiant.exe` start
without the Ubisoft Connect launcher running.

## What it does

It re-exports all **102** `UPC_*` functions of the real SDK loader, by the same
names and ordinals. This first cut is **instrumented**: every call is appended
to `upc_stub_log.txt` (created next to the DLL / in the game's working
directory) with a timestamp, and the function returns `UPC_Result_Ok` (0).

The point of this first version is twofold:

1. Get the game past the "Ubisoft Connect is required" gate so the packed
   executable unpacks and keeps running — the precondition for the memory dump
   in step 1 of the plan.
2. **Record exactly which UPC functions the client calls, in what order, and
   where it stalls.** That log is the spec for the next version, which will
   fill in real return data (user id, name, ticket, owned products) for the
   handful of functions that actually gate progress.

## Build

Linux (what this repo builds with):

```bash
sudo apt-get install mingw-w64
./build.sh
```

Produces `upc_r2_loader64.dll`.

## Install (on the game PC)

1. Back up the original: rename `D:\Games\XDefiant\upc_r2_loader64.dll` to
   `upc_r2_loader64.dll.orig`.
2. Copy this `upc_r2_loader64.dll` into `D:\Games\XDefiant\`.
3. Launch `XDefiant.exe` **directly** (not through Ubisoft Connect or
   BattlEye).
4. After it runs, send back `upc_stub_log.txt` from the game folder.

To revert, delete the stub and restore the `.orig` name.

## Status / caveats

- First-cut, best-effort. The real SDK uses out-parameters and an async event
  model (`UPC_EventNextPoll`); returning Ok without filling out-params may make
  the client read uninitialised data. If the game crashes rather than reaching
  the title screen, the log still tells us the last call before the crash,
  which is what we need to iterate.
- The stub is **not** a crack: it does not bypass purchase checks or DRM for
  redistribution. It exists so a legitimately-owned, now-offline client can
  reach its own local test backend.
