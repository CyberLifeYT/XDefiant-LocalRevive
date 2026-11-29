# 03 · Frontend reached — the Ubisoft Connect session gate

2026-11-28. Milestone: with the UPC stub filling the init getters, the client
**boots past startup and renders its own frontend UI** (XDefiant menu art). It
no longer crashes in our code. This is the first time the game runs.

## Where it stops now

The client shows an in-game dialog:

> **ATTENTION** — Ubisoft Connect has stopped running. You should close and
> restart your game to prevent any loss of functionality. **BRAVO-02**

Observed startup call sequence (stable across runs):

```
UPC_Init → UPC_ContextCreate → UPC_ApplicationIdGet → UPC_InstallChunkListGet
→ UPC_InstallLanguageGet_Extended → UPC_EventNextPoll ×~1000 → UPC_UserGet ×6
→ UPC_Uninit   (then the dialog, and the client tears down Connect)
```

Key reads from the argument log:

- **`UPC_EventNextPoll(ctx=0, rdx=<stack out>, r8, r9=<event ptr>)`** — the
  client's event pump. We return `Ok` with no event. The client polls ~1000
  times over ~35s, never receives the "Connect ready / user online" event it is
  waiting for, and times out → it declares Connect stopped. **This is the gate.**
- **`UPC_UserGet(ctx=0, userId=0, r8=<out UPC_User**>, r9=<const .rdata>)`** —
  the client asks for the current user 6 times; we return nothing, so there is
  no signed-in user even if the session were alive.
- The client never reaches `UPC_TicketGet` / `UPC_NameGet` / `UPC_IdGet`: it
  gives up at the "is Connect alive and is a user present?" stage, before any
  login HTTPS call.

## What this means

XDefiant is an always-online title with no real single-player/offline mode, so
there is no offline path to fall into — the `UplayPcIsInOfflineMode` string is
an error-message line, not a usable mode. Reaching the menu/lobby genuinely
requires convincing the client that **Connect is alive with a signed-in user**,
then satisfying the online services behind it. That is two pieces:

1. **Emulate the Connect session locally (in the stub):** deliver the right
   `UPC_Event`(s) from `EventNextPoll` so the client sees Connect come online,
   and return a well-formed `UPC_User` from `UserGet` (id, name). This needs the
   exact `UPC_Event` and `UPC_User` struct layouts.
2. **Stand up the mock backend:** once Connect is "up", the client will call
   `public-ubiservices.ubi.com` (see `docs/02`) for profile/parameters/etc.

## Why the next phase needs disassembly, not more guessing

We have mapped the UPC call contract by observing argument registers, which was
enough to pass the init getters. But crafting a valid `UPC_Event` / `UPC_User`
by trial and error is slow and risky (wrong struct layout = crash). The
efficient path is to **dump the unpacked `XDefiant.exe` image once and
disassemble**:

- the code that consumes `EventNextPoll`'s output, to learn the `UPC_Event`
  layout and which event type/id flips the client to "Connect online";
- the `UserGet` consumer, for the `UPC_User` layout;
- the liveness/timeout check that raises BRAVO-02.

The stub already contains an (opt-in) full-image scanner and a crash dumper hook;
extending it to write the unpacked `.text`/`.rdata` to disk gives us the bytes
to disassemble in the container (objdump/capstone).

## Status

- Step 1 (dependency map): **done** (`docs/01`, `docs/02`).
- Step 2 (redirect + mock sign-in): **in progress** — client boots to UI; the
  Connect-session emulation is the current blocker, and the mock backend follows.
- Current stub (`upc-stub/`) is a stable, UI-booting baseline to build on.
