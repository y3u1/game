# 55.255 版场景调度与离线对照

场景 worker 各自运行一条调查流程。Scout 最多交接两个有日志锚点的调查任务。每个任务通过独立的只读 SQLite 连接取一组有限的记录，模型只对这组记录提出建议。Core Hunter 核验建议后仍通过原工具提交证据。支线错误或超过截止时间时，主线继续使用已经返回的建议。

| 环境变量 | 默认值 | 作用 |
| --- | --- | --- |
| `AGENT_SCENARIO_WORKERS` | 10 | 同时运行的场景数，上限为 10 |
| `AGENT_STAGE0_WORKERS` | 0 | 0 表示 Stage 0 随场景并发运行。正数可设置独立上限 |
| `AGENT_SCOUT_TASKS` | 1 | 启用三张调查卡和结构化交接，设为 0 可关闭 |
| `AGENT_INVESTIGATION_WORKERS` | 2 | 单场的只读调查 worker。设为 0 只向原 Hunter 传递调查任务，设为 1 串行处理支线 |
| `AGENT_SCENE_MODEL_INFLIGHT` | 0 | 每场的模型请求在途上限。0 表示不限，正数可启用上限 |
| `AGENT_MODEL_INFLIGHT` | 0 | 同一次 runner 进程内的模型请求在途总上限。0 表示不限，正数可启用上限 |
| `AGENT_MAX_COST_RMB` | 19.00（B 榜） | 默认全局模式下的总预算。账本保留 8% 安全余量，可用于请求准入的额度为 ¥17.48 |

模型请求先排队，通过准入后再预留费用。HTTP 429 触发按模型共享的冷却期，并遵循有效的 `Retry-After`。临时错误退避重试，同一逻辑请求最多实际发送三次。网络超时造成的未知费用按预留上界结算。

对照场内并发时，在相同基线和输入上把 `AGENT_INVESTIGATION_WORKERS` 从 1 调到 2。对照 B 榜外层并发时，固定场内配置和 21 个输入场景，比较同时开启 3、7、10 场的整批完工时间。保留诊断时设置 `AGENT_WORK_ROOT` 和 `AGENT_RUN_ID`。运行目录下有 `runtime.json`、`requests.jsonl` 和各场景的 `stages.jsonl`。通过请求的发送和接收单调时间可以区分真实重叠与排队。

中断后可使用相同的输入、参数、输出目录、工作目录和运行 ID，并设置 `AGENT_RESUME=1`。已校验且哈希匹配的最终答案会被复用。未完成场景在新的工作目录重新运行，沿用原预算账本。

在 55.255 目录运行离线验证：

```sh
python -m unittest discover -s tests -p test_scheduling_handoff.py -v
```
