# Label_Index.json 字段说明

> 本文档描述参赛者盲测索引 `Label_Index.json` 的结构、字段含义与用法。
> 适用于 `data/train/<场景>/` 下的索引文件；B 榜盲测场景的索引结构相同，但不随本包发布。

---

## 1. 文件总览

| 项 | 说明 |
|---|---|
| **作用** | 一个场景内**全部记录**的"ID 全集 + 定位信息"。参赛者据此知道有哪些记录、每条在哪个文件的第几条/行，自行读取正文并判断是否恶意，最后从全集里挑出恶意 ID 提交。 |
| **盲测安全** | 仅含定位信息（文件 + 序号），**不含任何记录正文、特征或标签**。所有答案字段都在 `Label.json`，评分阶段才用。 |
| **顶层结构** | 一个 **JSON 对象**，以 `physical_record_id` 为键，值只有两个字段。 |
| **覆盖范围** | 场景内**所有记录**（1..N），不仅是 gold 答案。 |

顶层形态：
```json
{
  "pr-0b91fba0d4f3421b95ae47b7": { "linenumber": 1, "filepath": "data/DC-01.example.local/ecar.json" },
  "pr-...": { "linenumber": ..., "filepath": "data/..." },
  ... (覆盖该场景全部记录)
}
```

> 上面的 ID 与文件名仅为形态示意，实际取值以各场景的 `Label_Index.json` 为准。

---

## 2. 字段说明（共 2 个值字段 + 1 个键）

| 字段 | 位置 | 类型 | 含义 |
|---|---|---|---|
| `physical_record_id` | **键** | string | 记录全局唯一 ID（`pr-` 前缀）；**参赛者提交的就是它** |
| `linenumber` | 值 | int ≥ 1 | 该记录在所属文件内的 **1 基序号**（见第 3 节：对 JSONL/单行文本=第几行，对 XML=第几个 `<Event>`，对 Bash history=第几条“时间戳＋命令”记录） |
| `filepath` | 值 | string | 盲测包内路径（带 `data/` 前缀），如 `data/DC-01.example.local/ecar.json` |

> 除此之外**没有别的字段**。记录正文（命令行、网络连接、进程…）和标签都不在索引里——参赛者按 `filepath` 自己读取第 `linenumber` 条/行。

---

## 3. 如何按 `linenumber` 读取一条记录

`linenumber` 是"该文件内第几条记录"，从 1 开始。怎么取正文取决于文件格式（由 `filepath` 后缀判断）：

| `filepath` 后缀 | 格式 | 取法 | 说明 |
|---|---|---|---|
| `.json` | JSONL（ecar / zeek） | 读第 `linenumber` 行，按 JSON 解析 | 一行一条 |
| `.xml` | Windows 事件（sysmon / security） | 取第 `linenumber` 个 `<Event>...</Event>` 块 | 一块一条，跨多行 |
| `.log` 等 | 单行文本（syslog） | 读第 `linenumber` 行 | 一行一条 |
| `.bash_history` | Bash 命令历史 | 取第 `linenumber` 条记录 | 一条记录以 `#` + Unix 时间戳标记开始，其后为命令正文 |

伪代码：
```python
# .json (JSONL)
line = open(filepath).readlines()[linenumber - 1]
record = json.loads(line)

# .xml
events = re.findall(r"<Event\b.*?</Event>", open(filepath).read(), re.DOTALL)
record_xml = events[linenumber - 1]

# 单行文本（例如 syslog）
line = open(filepath).readlines()[linenumber - 1]

# .bash_history（按时间戳标记分组，一条记录 = 标记行 + 其后命令行）
records = []
current = None
for raw_line in open(filepath, encoding="utf-8"):
    text = raw_line.rstrip("\r\n")
    if re.fullmatch(r"#\d+", text):
        if current is not None:
            records.append(current)
        current = [text]
    elif current is not None:
        current.append(text)
if current is not None:
    records.append(current)
record = records[linenumber - 1]
```


---

## 4. 支持的日志类型（按 `filepath` 区分）

| filepath 形态 | 格式 | linenumber 含义 |
|---|---|---|
| `<host>/ecar.json` | 终端/主机事件（JSONL） | 第 N 行 |
| `<host>/windows_event_sysmon.xml` | Sysmon（XML） | 第 N 个 `<Event>` |
| `<host>/windows_event_security.xml` | Windows 安全事件（XML） | 第 N 个 `<Event>` |
| `<host>/syslog.log` | Linux syslog（文本） | 第 N 行 |
| `<host>/web_access.log` | Web 访问日志（文本） | 第 N 行 |
| `<host>/bash_history/*.bash_history` | Bash 命令历史 | 第 N 条“时间戳＋命令”记录 |
| `<采集目录>/conn.json` | Zeek 连接（JSONL） | 第 N 行 |
| `<采集目录>/dns.json` | Zeek DNS（JSONL） | 第 N 行 |
| `<采集目录>/http.json` | Zeek HTTP（JSONL） | 第 N 行 |
| `<采集目录>/ssl.json` | Zeek SSL/TLS（JSONL） | 第 N 行 |
| `<采集目录>/files.json` | Zeek 文件（JSONL） | 第 N 行 |
| `<采集目录>/x509.json` | Zeek 证书（JSONL） | 第 N 行 |
| `<采集目录>/ocsp.json` | Zeek OCSP（JSONL） | 第 N 行 |
| `<采集目录>/dhcp.json` | Zeek DHCP（JSONL） | 第 N 行 |
| `<采集目录>/smtp.json` | Zeek SMTP（JSONL） | 第 N 行 |
| `<采集目录>/pe.json` | Zeek PE（JSONL） | 第 N 行 |

> 采集目录名随场景不同（主机名、网段名、传感器名等），不固定；

> 索引不提供 `source_format` 字段；格式由 `filepath` 后缀推断（`.json`→JSONL、`.xml`→XML、`.bash_history`→按时间戳分组的命令历史、`.log`→单行文本）。

---

## 5. 与其他文件的关系

```
Label_Index.json        全部记录 ID 全集 + {linenumber, filepath}（盲测，无正文/标签）
        │  参赛者按 filepath+linenumber 读正文、判断恶意
        ▼
predict.json            参赛者挑出的恶意 ID 子集（physical_id_set / ta_physical_ids）
        │  评分：与 Label.json 的答案 ID 比对
        ▼
Label.json              答案 ID（哪些恶意、属哪个 TA 战术）—— A 榜公开，B 榜评分侧私有
```

- **提交对应**：`predict.json` 中每个 ID 都应来自本索引的键集合。
- **完整性**：`Label.json` 里每个参考 ID 一定是本索引的键。

---

## 6. 读取示例

以下 ID 与主机目录为示意，实际取值以各场景的 `Label_Index.json` 为准。

```json
{
  "pr-0b91fba0d4f3421b95ae47b7": {
    "linenumber": 1,
    "filepath": "data/DC-01.example.local/ecar.json"
  },
  "pr-21d6ef47d00d5a6e0a2707d7": {
    "linenumber": 2,
    "filepath": "data/DC-01.example.local/ecar.json"
  },
  "pr-a19685060d446db2220197b9": {
    "linenumber": 1,
    "filepath": "data/WKS-RND-018.example.local/windows_event_sysmon.xml"
  },
  "pr-f2827fe64650ed3295356d7b": {
    "linenumber": 1,
    "filepath": "data/LNX-SRV-018.example.local/bash_history/jing.wang.bash_history"
  }
}
```

读取示例：
- `pr-0b91...` → 读 `data/DC-01.example.local/ecar.json` 第 1 行（JSONL）。
- `pr-a196...` → 取 `data/WKS-RND-018.example.local/windows_event_sysmon.xml` 第 1 个 `<Event>` 块。
- `pr-f282...` → 取 `data/LNX-SRV-018.example.local/bash_history/jing.wang.bash_history` 第 1 条“时间戳＋命令”记录。
