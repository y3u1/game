# DataCon APT 日志调查系统

默认入口为 `submission_agent.runner`。每场从 `Label_Index.json` 定位原始日志，统一字段后并行执行一级行为关联和二级分桶 Sigma。一级命中可预确认；二级作为候选，无一级命中时，部分候选进入回退答案。证据、修订与战术声明保存在每场独立的 SQLite 数据库。

```mermaid
flowchart LR
  Logs[索引与原始日志] --> Unify[统一字段与日志库]
  Logs --> Sigma[分桶 Sigma]
  Unify --> Rules[一级 Zircolite]
  Unify --> Tools[本地溯源与分析工具]
  Rules --> Evidence[证据库]
  Sigma --> Evidence
  Tools --> Evidence
  Evidence <--> Model[可选模型调查]
  Evidence --> Answer[组装与校验]
  Answer --> Map[已选日志后置映射]
  Map --> Predict[predict.json]
```

```mermaid
flowchart TD
  Start[初筛与证据登记] --> C[保存本轮检查点]
  C --> Gate{模型、时间与预算充足}
  Gate -->|否| Build[从证据与回退信息组装]
  Gate -->|是| Scout[分诊]
  Scout -->|需要调查| Hunter[主调查与工具循环]
  Hunter --> Critic[按需独立审查]
  Critic --> Tactic[按需战术复核]
  Scout -->|允许跳过| Tactic
  Tactic --> Build
  Build --> Post[从已选证据补战术引用]
  Post --> Write[原子写入最终答案]
  Write --> Done[全部场景结束后写完成信号]
```

后置生产规则使用 SQLite，Zircolite 用于独立回放。最终答案只含 `physical_id_set` 和 `ta_physical_ids`。本地评分权重为战术 F1 30%、物理证据 F1 20%、步骤召回与物理精确率的调和平均 50%。指定 `AGENT_WORK_ROOT` 可保留运行版本、规则摘要、入库覆盖、分桶状态、回退来源与映射回执。验收时按场景区分规则零命中、不可求值与部分失败。

默认 `AGENT_FALLBACK_POLICY=baseline` 保留已验收的证据采纳方式。可选 `reviewed` 仅在没有一级命中时收紧回退：Sigma 候选须达到 high/critical 或由本地行为工具在同一物理记录上佐证。重叠规则不重复计票；两种口径的候选、来源和实际采用策略分别记录在工作目录。模型显式裁定仍优先于回退。

## 1 你需要提交什么

修改程序后构建 Docker 镜像，将镜像导出为 tar 文件并在平台题目页上传。平台会自动启动容器、注入答案目录和数据目录、运行镜像入口，并收取答案目录下的全部文件进行判分。

平台对每次提交只运行一次，失败不重跑（以平台实际配置为准）。提交前务必在本地完整跑通。

## 2 快速开始

前置条件：Docker；`make train-test` 还需要 `make`、`sh`、`python3`。Windows 建议在 WSL 或 Git Bash 中执行。

1. 解压 `参赛者初始Docker.zip`，进入 `参赛者初始Docker/` 目录。
2. 安装并启动 Docker Desktop（macOS / Windows）或 Docker Engine（Linux）。
3. 将 `train.zip` 解压到本工程的 `data/` 目录（压缩包内已含 `train/` 目录），形成 `data/train/<场景名>/{Label.json, Label_Index.json, data/}`。`train.zip` 包含 A 榜 3 个训练场景；B 榜 21 个盲测场景不随本包发布。

```bash
# Linux / macOS / Git Bash
unzip /path/to/train.zip -d data/

# Windows PowerShell
Expand-Archive -Path C:\path\to\train.zip -DestinationPath .\data
```

4. 在本目录执行：

```bash
docker info
make build
# 没有 make 时可直接构建：
# docker build -t contest-participant:local .
make train-test SCENARIO=2024-05-30-apt28
```

- `make build`：构建 `contest-participant:local` 镜像；
- `make train-test`：按平台运行契约启动镜像，生成预测并在容器外评分。

结果保存在：

```text
.local-output/train/<场景名>/predict.json
.local-output/train/<场景名>/evaluation.json
.local-output/train/done.txt
```

初始代码分数通常较低，低分不代表环境有问题；确认流程跑通后再改进分析逻辑。

## 3 工程结构

| 路径 | 用途 |
| --- | --- |
| `submission_agent/runner.py` | 入口、多场景调度与运行回执；读取 `DATA_PATH`、遍历场景、写出 `predict.json` 和 `done.txt` |
| `requirements.txt` | Python 依赖，增加依赖时固定精确版本 |
| `Dockerfile` | 镜像构建文件；入口为 `python -m submission_agent.runner` |
| `data/train/` | 本地训练场景，解压 `train.zip` 后生成，不进入镜像和提交包 |
| `scoring/score_predictions_v2.py` | 本地评分脚本 |
| `docs/Label_Index_字段说明.md` | 索引结构和各文件类型读取规则 |
| `scripts/` | 本地训练与评分脚本 |
| `Makefile` | `build`、`train-test`、`clean` |

`data/` 已被 `.dockerignore` 排除，不会进入镜像或提交包。

## 4 运行契约

### 4.1 环境变量

平台启动容器时注入以下环境变量：

| 变量 | 说明 |
| --- | --- |
| `ANSWER_PATH` | 答案输出目录，程序可写入。 |
| `DATA_PATH` | 题目数据根目录，程序只读。 |
| `OPENAI_BASE_URL` | OpenAI 兼容模型服务地址。 |
| `OPENAI_API_KEY` | 本次任务专用密钥，任务结束后立即失效。 |
| `OPENAI_MODEL` | 本次任务可用的模型，值为 JSON 数组字符串，例如 `["deepseek-v4.1-flash","deepseek-v4-pro","glm-5.3-flash","glm-5.3","hy4","hy4-flash"]`。 |

比赛运行容器只能访问内网，不能访问公网；模型网关地址由 `OPENAI_BASE_URL` 注入。所有依赖都要在 `docker build` 阶段安装好，运行阶段再执行 `pip install` 会失败。

### 4.2 数据目录

`DATA_PATH` 下每个场景一个子目录：

```text
$DATA_PATH/
├── <场景名>/
│   ├── Label_Index.json
│   └── data/
└── ...
```

遍历 `DATA_PATH` 下的全部场景，不要只处理第一个场景，不要写死场景名。`DATA_PATH` 只读，不得写入。

### 4.3 答案目录与完成信号

```text
$ANSWER_PATH/
├── <场景名>/predict.json
└── done.txt
```

- 每个场景一份 `predict.json`；
- 全部写完后，在 `ANSWER_PATH` 根目录创建空文件 `done.txt`；
- 平台收取 `ANSWER_PATH` 下的全部文件，不要放入与答案无关的文件；
- 入口由镜像的 `ENTRYPOINT` 指定，平台运行时不追加参数；程序必须全自动运行。

平台在 `done.txt` 被创建、程序正常退出或超时强制停止时结束并收取 `ANSWER_PATH` 下的全部文件。建议在全部答案写完后创建 `done.txt`。

### 4.4 运行身份

镜像以默认 root 用户运行，不要设置非 root `USER`。平台答案目录的归属和写入方式以平台实际配置为准；如答案目录写入失败，先检查镜像是否设置了非 root 用户。

### 4.5 运行时限

平台按整个题目（全部场景）计时，当前为 60 分钟（以平台实际配置为准）。计时从容器启动开始，到 `done.txt` 出现、程序正常退出或超时强制停止为止；不按单个场景分别计时。

超时后平台强制停止容器，并按 `ANSWER_PATH` 中已经写出的内容收取答案。模型调用计入该时限；使用推理模型时注意耗时，必要时采用并发、上下文压缩或降级策略。

## 5 数据格式

### 5.1 `Label_Index.json`

`Label_Index.json` 是一个 JSON 对象：键是提交答案时使用的 `physical_record_id`，值只包含 `filepath` 和 `linenumber`。

```json
{"pr-example": {"filepath": "data/DC-01.example.local/ecar.json", "linenumber": 1}}
```

`filepath` 以 `data/` 开头；`linenumber` 从 1 开始。读取规则：JSONL 取第 N 行，XML 取第 N 个 `<Event>`，`.bash_history` 取第 N 条，单行文本取第 N 行。完整规则见 `docs/Label_Index_字段说明.md` 和赛题说明 1.3 节。

### 5.2 训练标签 `Label.json`

训练场景的 `Label.json` 是标准答案，包含三个顶层字段：

| 字段 | 说明 |
| --- | --- |
| `ta_physical_ids` | 按 ATT&CK 战术编号组织的证据物理 ID |
| `physical_id_set` | 全部攻击物理记录 ID |
| `storyline_attack_steps` | 攻击步骤 S1…Sn，每步一组物理 ID，供评分器计算步骤覆盖 |

提交的 `predict.json` 只需要 `ta_physical_ids` 和 `physical_id_set`；`storyline_attack_steps` 不需要提交，也不能出现在 `predict.json` 中。

## 6 输出格式与评分

每份 `predict.json` 顶层只能包含两个字段：

```json
{
  "ta_physical_ids": {
    "TA0002": ["pr-...", "pr-...", "pr-..."],
    "TA0011": "pr-..."
  },
  "physical_id_set": ["pr-...", "pr-..."]
}
```

- `ta_physical_ids`：ATT&CK 战术阶段（TA）到战术证据 ID 的映射；键为大写 `TA` 加四位数字；值为单个证据 ID 或按优先级排列的非空数组，每个 TA 只判定前 3 个候选。
- `physical_id_set`：物理记录 ID 数组，列出判断为攻击记录的全部物理记录 ID，评分时去重。
- 两个字段独立判分；同一 ID 如要同时参与 TA 判分和物理记录判分，需要在两个字段中分别填写；未发现攻击时可提交空预测。

单个场景满分 100 分：

```text
场景得分 = 30 × F1_TA + 20 × F1_ID + 50 × StepScore
```

B 榜取全部 21 个场景得分的算术平均；未提交或结果文件无效的场景按 0 分计入分母。三项定义见赛题说明 1.4.2 节。

本地评分：

```bash
python3 scoring/score_predictions_v2.py \
  --gold data/train/<场景名>/Label.json \
  --prediction .local-output/train/<场景名>/predict.json
```

## 7 修改智能体

建议只替换 `submission_agent/runner.py` 中的 `analyze_records` 检测逻辑，保留模块入口、输入位置和输出结构。

`runner.py` 在模块顶部将 `ANSWER_PATH`、`DATA_PATH` 以及 `OPENAI_BASE_URL`、`OPENAI_API_KEY`、`OPENAI_MODEL` 读取为全局变量；路径只使用前两个，不读取其他路径变量。初始 `analyze_records` 不调用模型，需要时可直接使用这些变量。日志解析的参考实现位于 `runner.py` 末尾，主流程在其上方；不需要改解析器时保持原样即可。

增加 Python 依赖时：

1. 在 `requirements.txt` 中固定精确版本；
2. 修改 `Dockerfile` 安装依赖；
3. 重新执行 `make build`；
4. 运行至少一个 `make train-test`，并用其余训练场景检查格式适配。

不要把个人模型密钥、Token、`.env` 文件、私有数据或历史评测结果写入源码或镜像。

## 8 本地验证

以下命令都在本机运行 `contest-participant:local`：`make train-test` 会继续调用本地评分脚本，手动 `docker run` 只启动容器。

### 8.1 使用 Makefile

```bash
make build
make train-test SCENARIO=2024-05-30-apt28
```

可选训练场景：

- `2024-05-30-apt28`
- `apt29-adfs`
- `uat4356`

### 8.2 手动运行（不使用 Makefile）

```bash
mkdir -p ./output ./data
# 将 train.zip 解压到 ./data/（压缩包内已含 train/ 目录）

docker run --rm \
  -e ANSWER_PATH=/output \
  -e DATA_PATH=/data \
  -e OPENAI_BASE_URL=<模型服务地址> \
  -e OPENAI_API_KEY=<密钥> \
  -e OPENAI_MODEL='["<模型名>"]' \
  -v "$(pwd)/output:/output" \
  -v "$(pwd)/data/train:/data:ro" \
  contest-participant:local

find ./output -maxdepth 2 -type f
```

验证通过标准：每个场景目录下存在 `predict.json`，`ANSWER_PATH` 根目录存在 `done.txt`，容器正常退出且无未捕获异常。

## 9 提交

平台当前仅接受 tar 文件上传。开发完成后执行：

```bash
make build
docker save -o contest-participant_v1.tar contest-participant:local
```

命名要求：

| 项 | 要求 |
| --- | --- |
| 镜像名 | 仅小写字母、数字和 `-` `_` `.` |
| tag | 每次提交使用新版本号，例如 `v1`、`v2`；不要使用 `latest` |
| tar 文件名 | `{镜像名}_{tag}.tar`，仅允许字母、数字和 `.` `_` `-` |

在平台题目页的提交框上传 tar 文件。

## 10 模型调用

模型服务为 OpenAI 兼容接口。平台注入 `OPENAI_MODEL`，值为 JSON 数组字符串，例如 `["deepseek-v4.1-flash","deepseek-v4-pro","glm-5.3-flash","glm-5.3","hy4","hy4-flash"]`。使用 `json.loads` 解析，不要用 `.split(",")`。

```python
import json
import os

value = json.loads(os.environ.get("OPENAI_MODEL", "[]"))
models = value if isinstance(value, list) else [value]
```

模型名必须精确匹配，不支持通配或别名，名单外的模型会被拒绝。当前模型及思考控制支持值：

| 模型 | 是否可关闭思考 | `reasoning_effort` 支持值 |
| --- | --- | --- |
| `deepseek-v4.1-flash` | 可以，传 `none` | `none`、`low`、`high`、`max` |
| `deepseek-v4-pro` | 待平台确认 | 待平台确认 |
| `glm-5.3-flash` | 不可以，传 `none` 返回 400 | `low`、`medium`、`high`、`max` |
| `glm-5.3` | 不可以，传 `none` 返回 400 | `low`、`medium`、`high`、`max` |
| `hy4` | 可以，传 `none` | `none`、`low`、`medium`、`high`、`max` |
| `hy4-flash` | 待平台确认 | 待平台确认 |

模型价格（元/百万 token）：

| 模型 | 输入单价 | 输出单价 |
| --- | ---: | ---: |
| `deepseek-v4.1-flash` | 2 | 8 |
| `deepseek-v4-pro` | 9 | 27 |
| `glm-5.3-flash` | 0.8 | 2.8 |
| `glm-5.3` | 8 | 28 |
| `hy4` | 6 | 18 |
| `hy4-flash` | 0.5 | 2 |

费用按实际 token 用量计算：输入和输出 token 分别按对应单价（元/百万 token）计费，两部分相加。

每个智能体运行一次（一个容器从启动到结束）的模型费用限额为 **5 元**，请控制上下文长度、输出长度、调用次数和思考强度。

思考强度统一通过请求体顶层的 `reasoning_effort` 控制；不要传 `thinking`，网关会忽略。请显式设置 `reasoning_effort`，不要依赖默认值。

请求体顶层字段示例：

```
{
  "model": "deepseek-v4.1-flash",
  "messages": [{"role": "user", "content": "..."}],
  "reasoning_effort": "low"
}
```

`model` 从上面的清单中选择；`reasoning_effort` 按对应模型的支持值填写。Python OpenAI SDK 可用 `extra_body={"reasoning_effort": "low"}` 发送该顶层字段；其他语言直接放在请求 JSON 顶层。

`extra_body` 会把 `reasoning_effort` 放到请求体顶层；如果 SDK 支持直接传 `reasoning_effort=`，也可以直接写。对 `glm-5.3-flash`、`glm-5.3` 传 `none` 会返回 400；`deepseek-v4.1-flash` 不支持 `medium`；`deepseek-v4-pro` 的思考控制支持值待平台确认。不同模型支持值不同，建议按模型分别设置，不要统一传同一个值。

`OPENAI_API_KEY` 与你的程序在同一容器内，程序可以读取。密钥每次任务单独签发，有用量上限和有效期，任务一结束立即失效。不要写入代码、镜像、日志或代码仓库；平台会收取 `ANSWER_PATH` 下全部文件，写入答案目录会被带出。不要将密钥用于任务外的请求或发送给第三方。

平台对模型网关有并发和限流限制，具体数值以平台配置为准。模型调用计入 4.5 的整题时限；使用推理模型时注意耗时，必要时采用并发、上下文压缩或降级策略。

## 11 常见问题

1. **`docker info` 无法连接**

   Docker Desktop 或 Docker Engine 未启动。启动后重试。

2. **修改代码后结果不变**

   旧镜像不会自动读取新源码。重新执行 `make build`。

3. **平台报 `zip error: Nothing to do!`**

   `ANSWER_PATH` 为空，平台没有文件可打包。不需要自行对答案做 zip 压缩；这是平台内部打包空目录时的报错。检查程序是否在写文件前崩溃、是否创建了 `done.txt`、是否按场景写入了 `predict.json`。

4. **只有一个场景有分数**

   答案没有按场景分目录。按 `$ANSWER_PATH/<场景名>/predict.json` 输出，每个场景一份。

5. **平台超时**

   平台按整题 60 分钟计时（以实际配置为准），到点强制停止并按已写出内容收取。如果答案写完后平台仍在等待，检查是否创建了 `$ANSWER_PATH/done.txt`。

6. **平台启动即失败**

   常见原因是镜像架构不匹配或入口命令错误。arm64 机器构建时加 `--platform linux/amd64`；在本机用 `docker run` 复现入口错误。

7. **本地分数很低**

   初始检测逻辑只做少量关键词匹配，低分属正常现象。确认流程跑通后再改进分析逻辑。

