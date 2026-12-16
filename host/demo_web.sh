#!/bin/sh
# Browser demo: a site on 127.0.0.1:8080 and the holder app on 127.0.0.1:47110,
# with a throwaway software seed.  TEST ONLY.  Ctrl-C stops both.
cd "$(dirname "$0")" || exit 1
SEED=$(python3 -m authority.cli new-test-seed | tail -n 1)
echo "TEST ONLY seed (never use for anything real): $SEED"
python3 -m authority.web --context 127.0.0.1:8080 --port 8080 &
SITE=$!
python3 -m authority.app --software-seed "$SEED" --port 47110 &
APP=$!
trap 'kill $SITE $APP 2>/dev/null; exit 0' INT TERM
echo "Open http://127.0.0.1:8080/ in a browser."
wait
