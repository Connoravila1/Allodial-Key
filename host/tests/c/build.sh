#!/usr/bin/env bash
# Build the C test drivers for the statement parser with ASan and UBSan.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
MAIN="$HERE/../../../main"
OUT="${1:-$HERE/../../build}"
mkdir -p "$OUT"
CFLAGS="-std=c11 -Wall -Wextra -Werror -Wshadow -Wformat=2 -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all"
for t in statement_cli fuzz_statement; do
    gcc $CFLAGS "$HERE/$t.c" "$MAIN/authority_statement.c" "$MAIN/authority_pages.c" -o "$OUT/$t"
done
echo "built in $OUT"
