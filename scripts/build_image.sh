#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
IMAGE_NAME=${IMAGE_NAME:-contest-participant:local}
TARGET_PLATFORM=${TARGET_PLATFORM:-}
PYTHON_BASE=${PYTHON_BASE:-}
PIP_INDEX_URL=${PIP_INDEX_URL:-}

cd "$ROOT"

sh "$ROOT/scripts/fetch_hayabusa_takajo.sh"

set -- docker build -t "$IMAGE_NAME"
if [ -n "$TARGET_PLATFORM" ]; then
  set -- "$@" --platform "$TARGET_PLATFORM"
fi
if [ -n "$PYTHON_BASE" ]; then
  set -- "$@" --build-arg "PYTHON_BASE=$PYTHON_BASE"
fi
if [ -n "$PIP_INDEX_URL" ]; then
  set -- "$@" --build-arg "PIP_INDEX_URL=$PIP_INDEX_URL"
fi
set -- "$@" .

echo "[build] Running: $*"
exec "$@"
