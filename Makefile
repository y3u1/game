SHELL := /bin/sh

IMAGE_NAME ?= contest-participant:local
TARGET_PLATFORM ?=
PYTHON_BASE ?=
PIP_INDEX_URL ?=
REPO_NAME ?= contest-participant
VERSION ?= v1

.PHONY: help check build export train-run train-score train-test smoke-test clean

help:
	@echo "make build                                   构建当前平台镜像"
	@echo "make build TARGET_PLATFORM=linux/amd64       构建 amd64 平台镜像"
	@echo "make build PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple  使用国内 PyPI 镜像构建"
	@echo "make export VERSION=v1                       构建并导出提交 tar 包 (contest-participant_v1.tar)"
	@echo "make train-test SCENARIO=<名称>              用一个公开训练场景运行镜像并评分"
	@echo "make smoke-test                              本地无 Docker 冒烟测试（验证接口、索引与评分格式）"
	@echo "make clean                                   删除本地输出"

check:
	@command -v docker >/dev/null
	@docker info >/dev/null
	@test -f Dockerfile
	@test -f submission_agent/runner.py
	@test -d third_party/zircolite

build: check
	@IMAGE_NAME="$(IMAGE_NAME)" TARGET_PLATFORM="$(TARGET_PLATFORM)" PYTHON_BASE="$(PYTHON_BASE)" PIP_INDEX_URL="$(PIP_INDEX_URL)" sh scripts/build_image.sh

export: check
	@REPO_NAME="$(REPO_NAME)" VERSION="$(VERSION)" TARGET_PLATFORM="$(TARGET_PLATFORM)" PYTHON_BASE="$(PYTHON_BASE)" PIP_INDEX_URL="$(PIP_INDEX_URL)" sh scripts/export_submission.sh

train-run:
	@SCENARIO="$(SCENARIO)" IMAGE_NAME="$(IMAGE_NAME)" sh scripts/run_training.sh

train-score:
	@SCENARIO="$(SCENARIO)" sh scripts/score_training.sh

train-test: train-run train-score

smoke-test:
	@python3 scripts/local_smoke_test.py

clean:
	@rm -rf .local-output
