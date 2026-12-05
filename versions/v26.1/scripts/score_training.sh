#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
SCENARIO=${SCENARIO:-}
if [ -z "$SCENARIO" ]; then
  echo "用法：make train-score SCENARIO=<data/train 下的场景名>" >&2
  exit 2
fi
case "$SCENARIO" in *[!A-Za-z0-9_.-]*|'') echo "SCENARIO 名称无效" >&2; exit 2;; esac

OUTPUT_DIR="$ROOT/.local-output/train/$SCENARIO"
REFERENCE_LABEL="$ROOT/data/train/$SCENARIO/Label.json"
PREDICTION="$ROOT/.local-output/train/$SCENARIO/predict.json"
REPORT="$OUTPUT_DIR/evaluation.json"
SCORER_STDOUT="$OUTPUT_DIR/scorer_stdout.json"

python3 "$ROOT/scoring/score_predictions_v2.py" \
  --gold "$REFERENCE_LABEL" \
  --prediction "$PREDICTION" \
  --output "$REPORT" \
  --ta-evidence-limit 3 > "$SCORER_STDOUT"

python3 - "$REPORT" <<'PY'
import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(f"公开训练场景总分：{report['overall_score']:.6f} / 1.000000")
print(f"评估报告：{Path(sys.argv[1]).resolve()}")
PY
