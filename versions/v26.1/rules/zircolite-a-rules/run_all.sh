#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
    echo "Usage: sh run_all.sh /path/to/Zircolite /path/to/apt-agent-a-starter /path/to/new-output-dir" >&2
    exit 2
fi

bundle=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
zircolite=$1
starter=$2
output=$3
python=${PYTHON:-python3}
scorer="$starter/scoring/score_predictions_v2.py"
scenes="2024-05-30-apt28 apt29-adfs uat4356"

if [ ! -f "$scorer" ]; then
    echo "Official scorer not found: $scorer" >&2
    exit 2
fi
for scene in $scenes; do
    input="$starter/data/train/$scene"
    if [ ! -f "$input/Label.json" ] || [ ! -f "$input/Label_Index.json" ] || [ ! -d "$input/data" ]; then
        echo "A-board scene is incomplete: $input" >&2
        exit 2
    fi
done

mkdir -p -- "$(dirname -- "$output")"
mkdir -- "$output"
for scene in $scenes; do
    input="$starter/data/train/$scene"
    result="$output/$scene"
    sh "$bundle/run_scene.sh" "$zircolite" "$input" "$result"
    "$python" "$scorer" --gold "$input/Label.json" --prediction "$result/predict.json" \
        --output "$result/evaluation.json" --ta-evidence-limit 3 > /dev/null
done

"$python" - "$output" $scenes <<'PY'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
summary = {}
for scene in sys.argv[2:]:
    result = root / scene
    score = json.loads((result / "evaluation.json").read_text(encoding="utf-8"))
    performance = json.loads((result / "performance.json").read_text(encoding="utf-8"))
    records = score["physical_id_set"]
    summary[scene] = {
        "events": performance["events"],
        "gold": records["gold_ids"],
        "matched": records["true_positives"],
        "missed": records["false_negatives"],
        "extra": records["false_positives"],
        "official_score": score["overall_score"],
    }
    row = summary[scene]
    print(f"{scene}: {row['matched']}/{row['gold']} matched, "
          f"{row['missed']} missed, {row['extra']} extra, score {row['official_score']:.6f}")

(root / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
raise SystemExit(int(any(row["missed"] for row in summary.values())))
PY
