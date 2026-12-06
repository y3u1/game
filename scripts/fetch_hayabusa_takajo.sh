#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
HAYABUSA_VERSION="${HAYABUSA_VERSION:-4.5.1}"
TAKAJO_VERSION="${TAKAJO_VERSION:-2.17.0}"

HAYABUSA_DIR="${ROOT}/third_party/hayabusa"
TAKAJO_DIR="${ROOT}/third_party/takajo"
HAYABUSA_BIN="${HAYABUSA_DIR}/hayabusa"
TAKAJO_BIN="${TAKAJO_DIR}/takajo"
DUCKDB_LIB="${TAKAJO_DIR}/libduckdb.so"
DUCKDB_VERSION="${DUCKDB_VERSION:-1.2.1}"

if [ -x "$HAYABUSA_BIN" ] && [ -d "${HAYABUSA_DIR}/rules" ] && [ -x "$TAKAJO_BIN" ] && [ -f "$DUCKDB_LIB" ]; then
  echo "[fetch] Hayabusa (${HAYABUSA_VERSION}) & Takajo (${TAKAJO_VERSION}) already present."
  exit 0
fi

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

if [ ! -x "$HAYABUSA_BIN" ] || [ ! -d "${HAYABUSA_DIR}/rules" ]; then
  HAYABUSA_URL="https://github.com/Yamato-Security/hayabusa/releases/download/v${HAYABUSA_VERSION}/hayabusa-${HAYABUSA_VERSION}-lin-x64-musl.zip"
  HAYABUSA_ZIP="${TMP_DIR}/hayabusa.zip"
  echo "[fetch] Downloading Hayabusa v${HAYABUSA_VERSION} ..."
  curl -fSL --retry 3 --connect-timeout 20 -o "$HAYABUSA_ZIP" "$HAYABUSA_URL"
  rm -rf "$HAYABUSA_DIR"
  mkdir -p "$HAYABUSA_DIR"
  python3 - "$HAYABUSA_ZIP" "$HAYABUSA_DIR" <<'PY'
import os, sys, zipfile
from pathlib import Path

zip_path = Path(sys.argv[1])
dest_dir = Path(sys.argv[2])
with zipfile.ZipFile(zip_path, "r") as zf:
    zf.extractall(dest_dir)

# Normalize hayabusa binary name to <dest_dir>/hayabusa
bin_candidate = None
for p in dest_dir.iterdir():
    if p.is_file() and p.name.startswith("hayabusa"):
        bin_candidate = p
        break
if bin_candidate is None:
    for p in dest_dir.rglob("hayabusa*"):
        if p.is_file():
            bin_candidate = p
            break
if bin_candidate is None:
    raise RuntimeError("hayabusa binary not found in archive")
target = dest_dir / "hayabusa"
if bin_candidate != target:
    bin_candidate.rename(target)
os.chmod(target, 0o755)
PY
  echo "[fetch] Installed Hayabusa -> ${HAYABUSA_BIN}"
fi

if [ ! -x "$TAKAJO_BIN" ]; then
  TAKAJO_URL="https://github.com/Yamato-Security/takajo/releases/download/v${TAKAJO_VERSION}/takajo-${TAKAJO_VERSION}-lin-x64-gnu.zip"
  TAKAJO_ZIP="${TMP_DIR}/takajo.zip"
  echo "[fetch] Downloading Takajo v${TAKAJO_VERSION} ..."
  curl -fSL --retry 3 --connect-timeout 20 -o "$TAKAJO_ZIP" "$TAKAJO_URL"
  rm -rf "$TAKAJO_DIR"
  mkdir -p "$TAKAJO_DIR"
  python3 - "$TAKAJO_ZIP" "$TAKAJO_DIR" <<'PY'
import os, sys, zipfile
from pathlib import Path

zip_path = Path(sys.argv[1])
dest_dir = Path(sys.argv[2])
with zipfile.ZipFile(zip_path, "r") as zf:
    zf.extractall(dest_dir)

bin_candidate = None
for p in dest_dir.iterdir():
    if p.is_file() and p.name.startswith("takajo"):
        bin_candidate = p
        break
if bin_candidate is None:
    for p in dest_dir.rglob("takajo*"):
        if p.is_file():
            bin_candidate = p
            break
if bin_candidate is None:
    raise RuntimeError("takajo binary not found in archive")
target = dest_dir / "takajo"
if bin_candidate != target:
    bin_candidate.rename(target)
os.chmod(target, 0o755)
PY
  echo "[fetch] Installed Takajo -> ${TAKAJO_BIN}"
fi

if [ ! -f "$DUCKDB_LIB" ]; then
  DUCKDB_URL="https://github.com/duckdb/duckdb/releases/download/v${DUCKDB_VERSION}/libduckdb-linux-amd64.zip"
  DUCKDB_ZIP="${TMP_DIR}/libduckdb.zip"
  echo "[fetch] Downloading libduckdb v${DUCKDB_VERSION} for Takajo ..."
  curl -fSL --retry 3 --connect-timeout 20 -o "$DUCKDB_ZIP" "$DUCKDB_URL"
  mkdir -p "$TAKAJO_DIR"
  python3 - "$DUCKDB_ZIP" "$TAKAJO_DIR" <<'PY'
import sys, zipfile
from pathlib import Path
with zipfile.ZipFile(sys.argv[1], "r") as zf:
    zf.extract("libduckdb.so", sys.argv[2])
PY
  echo "[fetch] Installed libduckdb.so -> ${DUCKDB_LIB}"
fi
