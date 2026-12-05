# DataCon2026 APT Agent v26 离线验收

Step 2 commit `335f824`.

## 结论与口径

基线为本地提交 `3c3af5d`。Step 1 提交为 `798d07c`。两个阶段分别完成 41 个场景的 Standard 与 zero_a，均核对了容器退出状态、Zircolite 版本、投影与最终答案一致性、规则运行回执。zero_a 屏蔽 A01–A20 和 B27–B28，保留通用行为规则。两个模式使用相同输入，因此 82 份回归对应 41 个场景。五场有金标，其余 36 场只统计证据数量和规则命中。

固定镜像 `sha256:c6fd304e597386d623c82c301600c5189e031feb65604ed2b2be86c4982e1dc8`。最终运行源文件摘要 `e7e5303bebb4f28cc59ebc7d5769d981842518d15ad24337ef95f6e2131f688f`。容器断网，模型列表为空，日志记录零调用、零费用。线上 Prefix Cache、实际费用与榜单成绩须在线测量。

## 有金标场景

| 场景 | 模式 | 基线分 | Step 1 | Step 2 | TP / FP | 命中步骤 / 总数 | 多报 TA | 漏报 TA |
|---|---|---:|---:|---:|---|---|---|---|
| A1 | standard | 100.0000 | 100.0000 | 100.0000 | 21 / 0 | 6 / 6 | 无 | 无 |
| A2 | standard | 100.0000 | 100.0000 | 100.0000 | 27 / 0 | 10 / 10 | 无 | 无 |
| A3 | standard | 100.0000 | 100.0000 | 100.0000 | 27 / 0 | 7 / 7 | 无 | 无 |
| Dragonfly | standard | 73.9062 | 73.9062 | 73.9062 | 51 / 0 | 5 / 6 | 无 | TA0001, TA0004, TA0009, TA0010 |
| MuddyWater | standard | 59.9138 | 67.0567 | 67.0567 | 18 / 0 | 3 / 5 | 无 | TA0008, TA0011, TA0040 |
| A1 | zero_a | 0.0000 | 0.0000 | 0.0000 | 0 / 0 | 0 / 6 | 无 | TA0002, TA0003, TA0005, TA0006, TA0011, TA0112 |
| A2 | zero_a | 0.0000 | 0.0000 | 31.8495 | 2 / 0 | 1 / 10 | 无 | TA0002 |
| A3 | zero_a | 54.5299 | 54.5299 | 54.5299 | 12 / 0 | 2 / 7 | 无 | TA0005 |
| Dragonfly | zero_a | 0.0000 | 0.0000 | 22.8524 | 2 / 0 | 1 / 6 | 无 | TA0001, TA0002, TA0004, TA0009, TA0010, TA0011 |
| MuddyWater | zero_a | 59.9138 | 67.0567 | 67.0567 | 18 / 0 | 3 / 5 | 无 | TA0008, TA0011, TA0040 |

完整物理 ID、每一步的命中记录、TA 最终引用、TP 和 FP 保存在 [逐场评分回执](v26/v26s2/scores.json)。两个阶段每份答案和扫描输出的摘要见 [Step 1](v26/v26s1/acceptance.json) 和 [Step 2](v26/v26s2/acceptance.json)。

## 历史固定物理集回放

A 榜回放保持平台返回的物理 ID，恢复仍有已选锚点的初筛 TA，再执行确定性映射和旧 LLM 主张的充分性校验。M24 使用原调查记录与同一物理行为的跨源孪生补齐。两种回放均在推理结束后加载金标。M24 的旧分取自 12 条原答案。

| 物理集 | TP / FP | 旧分 | 回放分 | 保留的 TA | medium 候选 |
|---|---|---:|---:|---|---|
| A1 | 21 / 0 | 94.0000 | 100.0000 | TA0002, TA0003, TA0005, TA0006, TA0011, TA0112 | 无 |
| A2 | 27 / 1 | 92.7273 | 98.7273 | TA0002, TA0005 | 无 |
| A3 | 27 / 0 | 94.0000 | 100.0000 | TA0002, TA0005 | 无 |
| M12 | 12 / 0 | 62.2466 | 70.8181 | TA0002, TA0006 | TA0008 |
| M24 | 24 / 0 | 62.2466 | 76.5873 | TA0002, TA0006 | TA0008 |

MuddyWater 两主机启动记录支持待审的 TA0008。缺乏远程目标或远程会话关联时 Stage 4A 保留候选；Stage 4B 可基于两主机上下文采纳。测试覆盖单主机无远程目标的拒收、跨主机放行、关联远程登录的确定性锁定。

## 新规则的取舍

下表按 Standard 计数，避免对同一批日志重复计数。TP / FP 指 Zircolite 返回记录的物理金标，不能直接证明 TA 标签正确。无金标场景单列。

| 规则 | 用途 | 有金标 TP / FP | 无金标命中 | 处置依据 |
|---|---|---|---:|---|
| B29 Office application spawning an interpreter or execution proxy | Tier-2 | 0 / 0 | 2 | 尚无有金标场景正例，保留候选 |
| B30 Office writes executable or script outside installed components | Tier-2 | 0 / 0 | 0 | 尚无有金标场景正例，保留候选 |
| B31 Proxy execution using an installation profile, scriptlet or writable module | Tier-2 | 0 / 0 | 7 | 尚无有金标场景正例，保留候选 |
| B32 Remote payload transfer with local execution or staging | Tier-2 | 0 / 0 | 37 | 尚无有金标场景正例，保留候选 |
| B33 SMTP attachment linked to endpoint delivery or activation | Tier-2 | 0 / 0 | 0 | 尚无有金标场景正例，保留候选 |
| B34 Hijackable DLL loaded outside system directories | Tier-1 | 2 / 0 | 0 | 单一行为有直接证据，五场有金标对照零背景命中 |
| B35 Startup executable or Run key referencing a writable payload | Tier-1 | 2 / 0 | 4 | 单一行为有直接证据，五场有金标对照零背景命中 |
| B36 Credential registry export, identity credential cmdlet or keyboard hook pair | Tier-1 | 3 / 0 | 14 | 单一行为有直接证据，五场有金标对照零背景命中 |
| B37 Remote task, process or service creation with explicit destination | Tier-2 | 0 / 27 | 2 | 有真实背景命中，只作调查线索 |
| B38 Office external connection, disguised executable or Explorer write followed by launch | Tier-2 | 0 / 0 | 1 | 尚无有金标场景正例，保留候选 |
| B39 Untrusted kernel driver or privilege transition to SYSTEM shell | Tier-2 | 0 / 0 | 1 | 尚无有金标场景正例，保留候选 |
| B40 Reverse tunnel configuration, shadow deletion or critical service stop | Tier-2 | 0 / 0 | 2 | 尚无有金标场景正例，保留候选 |

B34 初版把签名缺失也纳入未签名分支，在五个历史库预检中产生 4,984 条背景命中。最终规则要求更具体的签名状态、可写落点或同主机同文件近期写入佐证。B37 的显式远程命令也由正常管理活动使用，运行时进入 Tier-2。

B02、B06、B07、B08、B12、B14、B15 扩展了命令来源。对每个有金标场景比对修改前后的原始记录集合。各规则、各模式的新增背景 ID 和最终答案交集见 [逐条规则回执](v26/rule-review.json)。

## 41 场原始命中与最终物理证据数

单元格按“规则 × 次数”列出 B29–B40 的非零命中。无金标场景的命中量只能说明覆盖情况。

| 场景 | Standard 证据数 | Standard 命中 | zero_a 证据数 | zero_a 命中 |
|---|---:|---|---:|---|
| muddywater | 18 | B36 × 3 | 18 | B36 × 3 |
| dragonfly | 51 | B35 × 2, B37 × 9 | 2 | B35 × 2, B37 × 9 |
| uat4356 | 21 | B37 × 9 | 0 | B37 × 9 |
| apt29-adfs | 27 | B37 × 6 | 12 | B37 × 6 |
| 2024-05-30-apt28 | 27 | B34 × 2, B37 × 3 | 2 | B34 × 2, B37 × 3 |
| LSASS_campaign_01 | 27 | B31 × 2, B39 × 1 | 27 | B31 × 2, B39 × 1 |
| LSASS_campaign_02 | 12 | 0 | 12 | 0 |
| LSASS_campaign_03 | 33 | B31 × 2 | 33 | B31 × 2 |
| LSASS_campaign_04 | 42 | B32 × 4 | 42 | B32 × 4 |
| LSASS_campaign_05 | 2 | 0 | 2 | 0 |
| LSASS_campaign_06 | 3 | 0 | 3 | 0 |
| LSASS_campaign_07 | 4 | 0 | 4 | 0 |
| blind-01 | 1 | 0 | 1 | 0 |
| blind-02 | 1 | 0 | 1 | 0 |
| blind-03 | 0 | 0 | 0 | 0 |
| blind-04 | 17 | B32 × 18 | 17 | B32 × 18 |
| blind-05 | 8 | 0 | 8 | 0 |
| blind-06 | 1 | 0 | 1 | 0 |
| blind-07 | 2 | 0 | 2 | 0 |
| blind-08 | 4 | 0 | 4 | 0 |
| blind-09 | 3 | 0 | 3 | 0 |
| blind-10 | 1 | 0 | 1 | 0 |
| blind-11 | 1 | 0 | 1 | 0 |
| blind-12 | 1 | 0 | 1 | 0 |
| blind-13 | 2 | 0 | 2 | 0 |
| blind-14 | 0 | 0 | 0 | 0 |
| blind-15 | 5 | B32 × 6 | 5 | B32 × 6 |
| blind-16 | 0 | B32 × 1 | 0 | B32 × 1 |
| blind-17 | 1 | 0 | 1 | 0 |
| blind-18 | 1 | B32 × 2 | 1 | B32 × 2 |
| blind-19 | 1 | 0 | 1 | 0 |
| blind-20 | 0 | 0 | 0 | 0 |
| sealed-ce94f2bd83c0 | 3 | B35 × 1, B38 × 1 | 3 | B35 × 1, B38 × 1 |
| sealed-4ee3de8ac48d | 1 | 0 | 1 | 0 |
| sealed-dd771b5c6f30 | 1 | 0 | 1 | 0 |
| sealed-7a58c4055659 | 1 | B35 × 1 | 1 | B35 × 1 |
| sealed-ead8a4c6c822 | 3 | B29 × 2 | 3 | B29 × 2 |
| sealed-9c1371a0632d | 0 | B31 × 3, B32 × 4, B40 × 2 | 0 | B31 × 3, B32 × 4, B40 × 2 |
| sealed-6903dff9f218 | 25 | B32 × 2, B35 × 2, B36 × 14, B37 × 2 | 25 | B32 × 2, B35 × 2, B36 × 14, B37 × 2 |
| sealed-d7bebbe4a9bd | 11 | 0 | 11 | 0 |
| sealed-1de377518014 | 0 | 0 | 0 | 0 |

## 工程验收

Step 1 覆盖固定 tool_choice、锁定 TA 的删除与重排、真实字段门控、跨主机待审及独立远程登录正例。Step 2 覆盖 SMTP 多附件、驱动签名状态、扩充的规则路由、各新增 SQL 的正负例和打包输入卫生。全套结果见 [Step 1 单测](v26/v26s1/contracts-pytest.log) 与 [Step 2 单测](v26/v26s2/contracts-pytest.log)。

卫生检查扫描源码树中的归档与二进制文件标识、数值化 Playbook 页面链接，检查新增检测规则中的场景标识、域名、固定 IPv4 和哈希，并核对 Docker COPY 输入白名单。实验未获取外部 Playbook 原文或样本。对未带标签的记录无法计算误报率，本地结果也不能给出线上得分或缓存收益。

## 验证明细

- v26s1 使用固定镜像执行 unittest 和 pytest。pytest 回执为 `45 passed, 17 subtests passed in 25.25s`。
- v26s2 使用固定镜像执行 unittest 和 pytest。pytest 回执为 `53 passed, 29 subtests passed in 31.16s`。

Step 2 的 Sysmon 签名状态独立于签发者；SMTP 多附件从解析器传递到溯源图和双向文件查询；Kerberos、SMB Mapping、DCE/RPC 分通道进入原生规则。B34 对签名信息缺失的记录增加了同文件近期写入或跨源加载佐证，避免单条普通加载改变调查流程。

规则处置采用有金标的固定五场和既有回归用例，因此五场成绩属于已知数据回归。无金标场景和 zero_a 模式均未提供独立平台泛化分数。Step 3 保留为待审批。

## 离线得分变化

- A2 相对 Step 1 的改变量为 zero_a +31.8495。
- Dragonfly 相对 Step 1 的改变量为 zero_a +22.8524。

B29–B40 共有 3 条进入直接证据初筛；其余进入调查上下文。在全部有金标场景的两种模式下，逐 ID 核对最终答案新增物理 FP 均为 0。
