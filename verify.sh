#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

FROZEN_SDK_SHA="42e542c1cf4d0da6e34a51fd745f62323cd976d6cb4690fa5f5fa178cf80388d"

sha256_cmd() {
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$@"
    else
        sha256sum "$@"
    fi
}

echo "=== [1/6] Frozen core SHA-256 verification ==="
ACTUAL_SHA="$(sha256_cmd app_core_sdk/amn256_sdk.hpp | awk '{print $1}')"
if [ "$ACTUAL_SHA" != "$FROZEN_SDK_SHA" ]; then
    echo "ERROR: amn256_sdk.hpp SHA-256 mismatch: $ACTUAL_SHA != $FROZEN_SDK_SHA" >&2
    exit 1
fi
echo "[OK] Frozen core SHA-256 verified: $ACTUAL_SHA"

echo "=== [2/6] Lexical & isolation audit (0 forbidden terms) ==="
FORBIDDEN='[a]ead|[s]rnet|[c]aci|\b[s]zm\b|[d]rswsp|[s]tpmc|[i]dem'
TARGETS=(app_core_sdk crypto_lab docs README.md SECURITY.md CITATION.cff .zenodo.json Makefile)
if [ -f "paper/AMN-256_Beyond_Static_Cryptography_v1.0.tex" ]; then
    TARGETS+=(paper/AMN-256_Beyond_Static_Cryptography_v1.0.tex)
fi
if grep -rniE -I --exclude-dir=build --exclude-dir=figures "$FORBIDDEN" "${TARGETS[@]}" 2>/dev/null; then
    echo "ERROR: forbidden lexical leak detected!" >&2
    exit 1
fi
if [ -f "paper/AMN-256_Beyond_Static_Cryptography_v1.0.pdf" ] && command -v pdftotext >/dev/null 2>&1; then
    if pdftotext paper/AMN-256_Beyond_Static_Cryptography_v1.0.pdf - | grep -niE "$FORBIDDEN" >/dev/null 2>&1; then
        echo "ERROR: forbidden lexical leak detected inside compiled PDF!" >&2
        exit 1
    fi
fi
echo "[OK] Lexical & isolation audit clean (0 occurrences)"

echo "=== [3/6] Build & run full C++17 test suite (-O3 -Wall -Wextra -Werror) ==="
make clean
make test

echo "=== [4/6] Historical organ isolation scripts ==="
make organs

echo "=== [5/6] UBSan strict (-fsanitize=undefined -fno-sanitize-recover=undefined) ==="
make ubsan

if [ "${1:-}" = "--bench" ] || [ "${1:-}" = "--full" ]; then
    echo "=== [5b] Exhaustive benchmark (make bench) ==="
    make bench
fi

if [ "${1:-}" = "--sanitizers" ] || [ "${1:-}" = "--full" ]; then
    echo "=== [5c] Full sanitizers (ASan + UBSan) ==="
    make sanitizers
fi

echo "=== [6/6] Frozen core & lab SHA-256 checksums ==="
sha256_cmd \
    app_core_sdk/amn256_sdk.hpp \
    app_core_sdk/amn256_c_bridge.cpp \
    app_core_sdk/amn256_selftest.cpp \
    crypto_lab/amn256_warzone_duplex.cpp \
    crypto_lab/amn256_telecom_redteam.cpp \
    crypto_lab/amn256_exhaustive_bench.cpp \
    crypto_lab/organs_historical/sample_1kb.txt

make clean
echo "=== VERIFY.SH COMPLETE: ALL CHECKS PASSED ==="
