#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
SCENARIO=${SCENARIO:-}
IMAGE_NAME=${IMAGE_NAME:-contest-participant:local}

if [ -z "$SCENARIO" ]; then
  echo "用法：make train-run SCENARIO=<data/train 下的场景名>" >&2
  exit 2
fi
case "$SCENARIO" in *[!A-Za-z0-9_.-]*|'') echo "SCENARIO 名称无效" >&2; exit 2;; esac

SCENARIO_DIR="$ROOT/data/train/$SCENARIO"
if [ ! -d "$SCENARIO_DIR/data" ] || [ ! -f "$SCENARIO_DIR/Label_Index.json" ]; then
  echo "训练场景不存在或不完整（需要 data/ 与 Label_Index.json）：$SCENARIO" >&2
  echo "请先将 train.zip 解压到 $ROOT/data/train/" >&2
  exit 2
fi

OUTPUT_ROOT="$ROOT/.local-output/train"
mkdir -p "$OUTPUT_ROOT"
rm -rf "$OUTPUT_ROOT/$SCENARIO"
rm -f "$OUTPUT_ROOT/done.txt"
chmod 777 "$OUTPUT_ROOT" 2>/dev/null || true

echo "[1/2] 按平台运行契约启动镜像，分析场景 ${SCENARIO}……"
docker run --rm \
  -e ANSWER_PATH=/output \
  -e DATA_PATH=/data \
  -e OPENAI_BASE_URL \
  -e OPENAI_API_KEY \
  -e OPENAI_MODEL \
  --mount "type=bind,src=$SCENARIO_DIR,dst=/data/$SCENARIO,readonly" \
  --mount "type=bind,src=$OUTPUT_ROOT,dst=/output" \
  "$IMAGE_NAME"

PREDICTION="$OUTPUT_ROOT/$SCENARIO/predict.json"
if [ ! -f "$PREDICTION" ]; then
  echo "未生成预测文件：$PREDICTION" >&2
  exit 1
fi
if [ ! -f "$OUTPUT_ROOT/done.txt" ]; then
  echo "未生成完成标记：$OUTPUT_ROOT/done.txt" >&2
  exit 1
fi

echo "[2/2] 预测文件：$PREDICTION"
python3 - "$PREDICTION" <<'PY'
import json
import sys
from pathlib import Path

prediction = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(
    "预测摘要："
    f"TA={len(prediction['ta_physical_ids'])} 个，"
    f"攻击记录ID={len(prediction['physical_id_set'])} 个。"
)
PY
