#!/usr/bin/env bash
# Build libqrhost.so: the firmware's own QR encoder, BC-UR code, k_quirc decoder and cUR, as a host
# library for host/authority/qr.py.  The firmware sources are copied unchanged so the shim headers (not the
# ESP-IDF ones) are what they find.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
FW="$HERE/../.."
OUT="${1:-$HERE/../build}"
SRC="$OUT/qrhost_src"
mkdir -p "$OUT" "$SRC"
for f in bcur.c bcur.h qrcode.c qrcode.h qrscan.h; do
    cp "$FW/main/$f" "$SRC/$f"
done
cp "$HERE/qrhost.c" "$SRC/qrhost.c"
K="$FW/components/k_quirc"
U="$FW/components/cUR/src"
gcc -std=gnu11 -O2 -g -fPIC -shared -Wall -Wno-unused-function -Wno-unused-parameter \
    -DCONFIG_HAS_CAMERA=1 -DCONFIG_DISPLAY_WIDTH=320 -DCONFIG_DISPLAY_HEIGHT=170 \
    -DK_QUIRC_ADAPTIVE_THRESHOLD -DK_QUIRC_BILINEAR_THRESHOLD -DK_QUIRC_THRESHOLD_GRID=6 -DQUIRC_FLOOD_FILL_STACK=1024 \
    -I"$SRC" -I"$HERE/shim" -I"$K/include" -I"$K/src" -I"$U" \
    "$SRC/qrhost.c" "$K"/src/k_quirc.c "$K"/src/k_quirc_decode.c "$K"/src/k_quirc_identify.c "$K"/src/k_quirc_version.c \
    "$U"/ur.c "$U"/ur_encoder.c "$U"/ur_decoder.c "$U"/fountain_encoder.c "$U"/fountain_decoder.c \
    "$U"/fountain_utils.c "$U"/bytewords.c "$U"/crc32.c "$U"/utils.c "$U"/sha256/sha256.c \
    -lm -o "$OUT/libqrhost.so"
echo "built $OUT/libqrhost.so"
