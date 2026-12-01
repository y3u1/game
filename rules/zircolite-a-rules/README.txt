Zircolite A 榜检测规则
=====================

20 条原生 Zircolite JSON 规则，使用本机 Apple Silicon 的 Zircolite 4.9.0 验证。
规则以公开 A 榜日志与标注为依据，适合复现三个公开场景。部分规则依赖样本中的
文件名、路径、目的地址和时间窗口。独立数据、B 榜和生产日志的效果仍待验证。

运行
----

准备已解压的 apt-agent-a-starter 和可执行的 Zircolite 4.9.0。解压本规则包后，
使用下面的命令一次运行三组公开场景。把前两个绝对路径换成你的实际路径，
输出目录请用新目录。脚本使用 Python 3.11+ 标准库。

    sh run_all.sh /path/to/Zircolite /path/to/apt-agent-a-starter ./runs/a-board

每组结果均由随 A.zip 提供的官方评分器验证。终端和 summary.json 报告命中数、
漏检数、额外候选数及官方评分。若存在漏检，脚本写完 summary.json 后以非零状态退出。

仅扫描一个场景时可运行：

    sh run_scene.sh /path/to/Zircolite \
      /path/to/apt-agent-a-starter/data/train/2024-05-30-apt28 \
      ./runs/2024-05-30-apt28

另外两个场景目录为 apt29-adfs 和 uat4356。每个场景单独扫描，可以复用相同规则
和配置。Zircolite 的输出可在 alerts.json 查看，predict.json 是按物理记录去重、
且每个战术最多保留三条证据的评分器输入。完整性可查看 performance.json 的
status 和 events，故障详情见 console.log 与 zircolite.log。

已转换为 events.ndjson 时，也可直接用 Zircolite 命令行加载规则 JSON。

    /path/to/Zircolite --events /path/to/events.ndjson --json-input \
      --config fields.json --ruleset rules_a_board.json --unified-db \
      --no-event-filter --rule-prefilter off \
      --add-index dkey dimg dlogon dsession duid dfuid dms ddstip \
      --outfile ./alerts.json

规则依赖 a_scene.py 生成的字段。转换器根据 Label_Index.json 的文件路径和记录
位置取原始事件，在输出中附上物理 ID。Windows XML 按 Event 计数，ECAR 与 Zeek
按 JSONL 行计数，syslog 按文本行计数，Bash history 按时间戳组计数。
标准答案 Label.json 仅由评分器读取。规则条件使用日志字段和事件关系，物理 ID
仅用于追溯、去重及生成评分文件。

规则如何命中
------------

A01–A05  Windows 下载目录和脚本执行、DLL 加载、进程退出及交互式登录关联。
A06–A11  AD FS 应用目录文件落地和加载、时区资源写入，以及相关进程生命周期。
A12–A17  Linux ECAR 的进程和会话，关联同主机用户的 RFC 5424 登录证据。
A18–A20  由端点 Java 连接匹配 Zeek TCP 五元组，再按同一传感器的 UID 和 FUID
         串起 SSL、文件与 X.509 证据。

进程关联使用 Sysmon ProcessGuid、ECAR 进程 UUID，或 Windows Security 的
主机、登录 ID 与 PID，并使用映像和时间窗口约束。跨来源关联在每个场景统一
SQLite 库里执行。Bash history、Web access 和其余 Zeek 类型按索引计入扫描，
当前规则专注于本批标准答案确实使用的日志类型。

引擎与规则库
------------

Zircolite 将日志展平成 SQLite 列后执行规则查询。默认合并库主要面向 Windows
Security、Sysmon 等日志，Linux 包主要面向 Auditd 和 Linux Sysmon。本机测试
副本分别带 4,529 条 Windows 合并规则和 217 条 Linux 规则。A 榜 75 条标注中，
31 条来自 Windows XML，38 条来自 ECAR，另有 2 条 syslog 和 4 条 Zeek。
若输入只有 Windows XML，按物理 ID 的召回上限是 31/75。ECAR、RFC 5424
和 Zeek 还需要相应的字段约定。回测将这些源归一化后，再使用专项规则扫描。
这里验证了上述原因在 A 榜的影响。用户原有实际运行的参数和规则文件仍有待比对。

回测结果
--------

场景                  扫描       正确/标注   额外候选  战术   步骤   官方分
2024-05-30-apt28       209109     27/27       0         2/2    10/10  1.000
apt29-adfs            312299     27/27       0         2/2    7/7    1.000
uat4356               409495     21/21       0         6/6    6/6    1.000
合计                  930903     75/75       0         10/10  23/23  1.000

正确与额外候选按附件的标准答案计数。随附件提供的起始关键词示范经同一个
官方评分器检验，输出 1,937 条候选、命中 0 条。它是关键词对照。现有规则库
诊断基于来源覆盖及实测字段映射。机器可读的分项结果见 evaluation.json。

官方资料
--------

Zircolite 4.9.0 用法
https://github.com/wagga40/Zircolite/blob/v4.9.0/docs/Usage.md

Zircolite 官方规则仓库
https://github.com/wagga40/Zircolite-Rules-v2
