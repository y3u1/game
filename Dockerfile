ARG PYTHON_BASE=python:3.12-slim-bookworm@sha256:8a7e7cc04fd3e2bd787f7f24e22d5d119aa590d429b50c95dfe12b3abe52f48b

# ---- builder: compile Zircolite native Cython kernel and install all Python deps ----
FROM ${PYTHON_BASE} AS builder

ARG PIP_INDEX_URL=""
ENV VIRTUAL_ENV="/opt/venv" \
    PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ZIRCOLITE_REQUIRE_NATIVE=1

RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential && \
    rm -rf /var/lib/apt/lists/* && \
    python -m venv "${VIRTUAL_ENV}" && \
    pip install --no-cache-dir --disable-pip-version-check --upgrade pip

COPY requirements.txt /tmp/requirements.txt
RUN if [ -n "${PIP_INDEX_URL}" ]; then \
      pip install --no-cache-dir --disable-pip-version-check --default-timeout=120 --retries=10 -i "${PIP_INDEX_URL}" -r /tmp/requirements.txt; \
    else \
      pip install --no-cache-dir --disable-pip-version-check --default-timeout=120 --retries=10 -r /tmp/requirements.txt; \
    fi && rm -f /tmp/requirements.txt

COPY third_party/zircolite /tmp/zircolite_src
RUN if [ -n "${PIP_INDEX_URL}" ]; then \
      pip install --no-cache-dir --disable-pip-version-check --default-timeout=120 --retries=10 -i "${PIP_INDEX_URL}" /tmp/zircolite_src; \
    else \
      pip install --no-cache-dir --disable-pip-version-check --default-timeout=120 --retries=10 /tmp/zircolite_src; \
    fi && rm -rf /tmp/zircolite_src

# Verify native Cython flattening kernel, OpenAI SDK, DuckDB, and LangGraph compiled cleanly
RUN python -c "import importlib.metadata as md; from zircolite.streaming import select_flatten_kernel; select_flatten_kernel('cython'); import openai, duckdb, langgraph; from langgraph.graph import StateGraph; from langgraph.checkpoint.sqlite import SqliteSaver; print('Builder verification OK: langgraph=' + md.version('langgraph'), 'duckdb=' + md.version('duckdb'))"

# ---- runtime: slim image without build toolchain ----
FROM ${PYTHON_BASE}

LABEL org.opencontainers.image.title="Contest Threat-Hunting Agent (Zircolite + Single-Agent)"
LABEL org.opencontainers.image.version="1.0.0"
LABEL contest.contract.version="2"
LABEL contest.runner.module="submission_agent.runner"

ENV VIRTUAL_ENV="/opt/venv" \
    PATH="/opt/venv/bin:${PATH}" \
    PYTHONPATH="/opt/contest" \
    ZIRCOLITE_HOME="/opt/zircolite" \
    ZIRCOLITE_CACHE_DIR="/opt/zircolite/cache" \
    HAYABUSA_HOME="/opt/hayabusa" \
    TAKAJO_BIN="/opt/takajo/takajo" \
    RULES_DIR="/opt/contest/rules" \
    DATA_KB_DIR="/opt/contest/data_kb" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=0

WORKDIR /workspace

COPY --from=builder /opt/venv /opt/venv
COPY third_party/zircolite/config /opt/zircolite/config
COPY third_party/zircolite/templates /opt/zircolite/templates
COPY third_party/hayabusa /opt/hayabusa
COPY third_party/takajo /opt/takajo
COPY submission_agent /opt/contest/submission_agent
COPY rules/final_rules.json /opt/contest/rules/final_rules.json
COPY rules/curated/unified_rules.json /opt/contest/rules/curated/unified_rules.json
COPY rules/curated/behavioral_unified_rules.json /opt/contest/rules/curated/behavioral_unified_rules.json
COPY rules/curated/unified_fields.json /opt/contest/rules/curated/unified_fields.json
COPY rules/curated/sigma_high_precision.json /opt/contest/rules/curated/sigma_high_precision.json
COPY data_kb /opt/contest/data_kb

# Pre-seed Zircolite rule analysis cache for validated compiled *.json rulesets in /opt/contest/rules
RUN apt-get update && \
    apt-get install -y --no-install-recommends libcurl4 && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p "${ZIRCOLITE_CACHE_DIR}" && \
    /opt/hayabusa/hayabusa help >/dev/null && \
    (cd /opt/takajo && LD_LIBRARY_PATH=/opt/takajo ./takajo -h >/dev/null) && \
    python -c "from pathlib import Path; from zircolite.analysis_cache import seed; from submission_agent.zircolite_tool import discover_rulesets; jsons = [p for p in discover_rulesets(Path('/opt/contest/rules')) if p.suffix.lower() == '.json']; print('Pre-seeding rulesets:', [str(p) for p in jsons]); seed(jsons) if jsons else print('No JSON rulesets to pre-seed yet'); import submission_agent.runner; from zircolite.streaming import select_flatten_kernel; select_flatten_kernel('cython'); print('Runtime verification OK')"

# 平台评测时答案目录由平台创建，镜像以默认 root 用户运行，不要设置非 root USER。
USER root
ENTRYPOINT ["python", "-m", "submission_agent.runner"]
