#!/usr/bin/env bash
# Build diagnostic variants of the stub.
set -euo pipefail
cd "$(dirname "$0")"
CC=x86_64-w64-mingw32-gcc
COMMON="-O2 -I. -shared upc_r2_loader64.def -Wl,--enable-stdcall-fixup -static-libgcc"
MINHOOK="vendor/minhook/src/hook.c vendor/minhook/src/buffer.c vendor/minhook/src/trampoline.c vendor/minhook/src/hde/hde64.c vendor/minhook/src/hde/hde32.c"
$CC $COMMON -o upc_r2_loader64.dll upc_stub.c
$CC -DUPC_STUB_DUMP_MODULE $COMMON -o upc_r2_loader64_dumper.dll upc_stub.c
$CC -DUPC_STUB_NETLOG $COMMON -o upc_r2_loader64_netlog.dll upc_stub.c netlog.c $MINHOOK -lws2_32
$CC -DUPC_STUB_NETLOG -DUPC_STUB_REDIRECT $COMMON -o upc_r2_loader64_redirect.dll upc_stub.c netlog.c $MINHOOK -lws2_32
echo "Built: upc_r2_loader64.dll (normal), _dumper.dll, _netlog.dll, _redirect.dll"
