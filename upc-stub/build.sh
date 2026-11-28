#!/usr/bin/env bash
# Build the UPC stub DLL (Windows x64) with mingw-w64.
#   Linux:   sudo apt-get install mingw-w64 && ./build.sh
set -euo pipefail
cd "$(dirname "$0")"
x86_64-w64-mingw32-gcc -O2 -shared \
    -o upc_r2_loader64.dll \
    upc_stub.c upc_r2_loader64.def \
    -Wl,--enable-stdcall-fixup -static-libgcc
echo "Built upc_r2_loader64.dll ($(stat -c%s upc_r2_loader64.dll) bytes)"
