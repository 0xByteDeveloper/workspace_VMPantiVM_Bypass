#!/bin/bash
# KozVM Standalone - Zig ile Windows x64 capraz derleme (mingw-w64, statik)
set -e
SRC="$(cd "$(dirname "$0")" && pwd)"
OUT="$SRC/KozVM-Standalone.exe"
# Zig 0.17.1 (pip ziglang) ile capraz derleme; farkli surumde ZIG=... ile override edilebilir
if [ -n "$ZIG" ]; then ZIGCMD="$ZIG"; else ZIGCMD="python3 -m ziglang c++"; fi
$ZIGCMD -target x86_64-windows-gnu -std=c++17 -O2 -Wall -Wextra \
  -static \
  -I"$SRC/src" -I"$SRC/third_party/unicorn/include" \
  "$SRC/src/main.cpp" "$SRC/src/kozvm.cpp" "$SRC/src/debugger.cpp" \
  "$SRC/src/discovery.cpp" "$SRC/src/remote.cpp" "$SRC/src/lde.cpp" \
  "$SRC/src/config.cpp" "$SRC/src/util.cpp" \
  -o "$OUT"
ls -la "$OUT"
