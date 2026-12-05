# 自定义规则库目录 (`rules/`)

请将 Zircolite 规则库放入本目录（构建 Docker 镜像时会自动打包至 `/opt/contest/rules`）：

- **已编译的 Zircolite JSON 规则集**：`*.json`（例如 `rules_windows_merged.json`、`custom_rules.json` 等）。
  - Docker 构建阶段会自动对本目录下的 `*.json` 规则集预热 Zircolite 分析缓存（`ZIRCOLITE_CACHE_DIR`），显著减少运行阶段耗时。
- **原生 Sigma YAML 规则**：`*.yml` / `*.yaml`（支持子目录）。
  - 运行时由 Zircolite 内置的 pySigma 自动转换为 SQLite 查询，并支持通过 `ZIRCOLITE_PIPELINES` 指定 pipeline（默认 `sysmon,windows-logsources`）。

## 环境变量覆盖（可选）
- `RULES_DIR`：自定义规则目录路径（默认自动探测 `/opt/contest/rules` 或工程根目录 `./rules`）。
- `ZIRCOLITE_PIPELINES`：转换原生 Sigma YAML 时使用的逗号分隔 pipeline 列表（例如 `sysmon,windows-logsources`）。
- `ZIRCOLITE_MIN_LEVEL`：最低告警级别过滤（如 `low`、`medium`、`high`、`critical`，默认不过滤或由 Agent 按需指定）。
