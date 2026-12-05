#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
    echo "Usage: sh run_scene.sh /path/to/Zircolite /path/to/scene /path/to/new-output-dir" >&2
    exit 2
fi

bundle=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
zircolite=$1
scene=$2
output=$3
python=${PYTHON:-python3}

mkdir -p -- "$(dirname -- "$output")"
mkdir -- "$output"
output=$(CDPATH='' cd -- "$output" && pwd)

"$python" "$bundle/a_scene.py" prepare "$scene" "$output/events.ndjson"
ZIRCOLITE_NO_CACHE=1 "$zircolite" \
    --events "$output/events.ndjson" --json-input --config "$bundle/fields.json" \
    --ruleset "$bundle/rules_a_board.json" --unified-db --no-event-filter \
    --rule-prefilter off --add-index dkey dimg dlogon dsession duid dfuid dms ddstip \
    --outfile "$output/alerts.json" --performance-json "$output/performance.json" \
    --logfile "$output/zircolite.log" --quiet > "$output/console.log" 2>&1 || {
        cat "$output/console.log" >&2
        exit 1
    }
"$python" "$bundle/a_scene.py" predict "$output/alerts.json" "$output/predict.json" \
    --performance "$output/performance.json"
