#!/bin/bash
# v7: dispatcher (sabit cagirici) desen yardimcilarinin Linux birim testi.
# pattern.h saf fonksiyonlar icerir; lde.cpp ile birlikte derlenir.
set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="${SCRIPT_DIR}/build_test_dispatcher"
mkdir -p "$OUT"
g++ -std=c++17 -O2 -Wall -Wextra -I"${SCRIPT_DIR}/../src" \
    "${SCRIPT_DIR}/test_dispatcher_pattern.cpp" "${SCRIPT_DIR}/../src/lde.cpp" \
    -o "$OUT/test_dispatcher"
"$OUT/test_dispatcher"
