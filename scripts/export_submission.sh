#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
REPO_NAME=${REPO_NAME:-contest-participant}
VERSION=${VERSION:-v1}
TARGET_PLATFORM=${TARGET_PLATFORM:-}
PYTHON_BASE=${PYTHON_BASE:-}
PIP_INDEX_URL=${PIP_INDEX_URL:-}

if [ "$VERSION" = "latest" ]; then
  echo "错误：平台禁止使用 latest 作为 tag，请使用版本号（如 VERSION=v1）。" >&2
  exit 2
fi

case "$REPO_NAME" in
  *[!a-z0-9._-]*|'')
    echo "错误：镜像名 '$REPO_NAME' 非法，仅允许小写字母、数字和 - _ ." >&2
    exit 2
    ;;
esac

case "$VERSION" in
  *[!A-Za-z0-9._-]*|'')
    echo "错误：版本号 '$VERSION' 非法，仅允许字母、数字和 - _ ." >&2
    exit 2
    ;;
esac

IMAGE_TAG="${REPO_NAME}:${VERSION}"
TAR_FILE="${ROOT}/${REPO_NAME}_${VERSION}.tar"

echo "[1/2] 构建镜像 ${IMAGE_TAG} ..."
IMAGE_NAME="$IMAGE_TAG" \
TARGET_PLATFORM="$TARGET_PLATFORM" \
PYTHON_BASE="$PYTHON_BASE" \
PIP_INDEX_URL="$PIP_INDEX_URL" \
sh "$ROOT/scripts/build_image.sh"

echo "[2/2] 导出提交包 ${TAR_FILE} ..."
docker save -o "$TAR_FILE" "$IMAGE_TAG"
ls -lh "$TAR_FILE"
echo "[OK] 提交包已就绪：${TAR_FILE}"
