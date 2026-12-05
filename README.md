# DataCon 2026 APT 日志调查系统

系统从场景日志中选取物理证据 ID，映射到 ATT&CK 战术，并为每个场景生成 `predict.json`。本仓库同时保存两个可独立运行的版本。仓库根目录原有代码的说明已移至[原版 README](docs/README-before-dual-version.md)。

## 选择版本

| 源码 | 镜像标签 | 适用场景与验证结果 |
|---|---|---|
| [55.255 基线](versions/baseline-55.255/) · `7f8dbf9` | `datacon-full:7f8dbf9` | 复查历史行为。55.255 是原提交报告的 B 榜成绩，重建镜像未重新上榜。 |
| [v26.1](versions/v26.1/) · `493c50f` | `datacon-full:493c50f` | 审查新版多主机证据保留、调查角色预算、确定性战术映射及误报控制。41 个场景各跑 Standard、zero_a 两种模式。 |

v26.1 在 Standard 离线验收中，A1、A2、A3 各 100 分，MuddyWater 为 67.0567，Dragonfly 为 73.9062。放宽证据剪枝后，一组 MuddyWater 历史 Hunter 候选回放新增 10 条误报。新版六场在线复验按要求提前停止，尚无完整在线结论。[v26.1 离线报告](reports/v26.1-offline-report.md) · [历史验收报告](reports/)

## 加载完整系统

从 [GitHub Releases](https://github.com/y3u1/game/releases) 获取发布附件 `DataCon-complete-55.255-v26.1.zip`。附件包含两套 Linux Docker 镜像及运行依赖。以下示例使用 Windows PowerShell 和 Linux 容器模式的 Docker。

```powershell
Get-FileHash ./DataCon-complete-55.255-v26.1.zip -Algorithm SHA256
Expand-Archive ./DataCon-complete-55.255-v26.1.zip ./datacon-release
docker load -i ./datacon-release/system-images.tar
docker image inspect datacon-full:7f8dbf9 datacon-full:493c50f --format '{{.RepoTags}} {{.Config.Entrypoint}}'
```

附件 SHA-256 为 `a85370761b5f0a8f9f3bc71274ada859ab0891369ed5dc140fffefe0dfe2f016`。

## 离线运行

准备自己的授权日志。输入目录下每个场景各占一个子目录，其中包含 `Label_Index.json` 和 `data/`。索引内的文件路径应能定位到该场景的日志。例如：

```text
input/
  case01/
    Label_Index.json
    data/
      ...
```

在包含 `input` 的目录执行下列命令。切换版本时修改第一行；答案按镜像版本分别保存。

```powershell
$revision = '493c50f'  # 历史基线改为 7f8dbf9
$inputDir = (Resolve-Path ./input).Path
$outputDir = (New-Item -ItemType Directory -Force "./answers-$revision").FullName
docker run --rm --network none --mount "type=bind,source=$inputDir,target=/data,readonly" --mount "type=bind,source=$outputDir,target=/answers" -e DATA_PATH=/data -e ANSWER_PATH=/answers -e OPENAI_MODEL=[] -e AGENT_MAX_COST_RMB=0 "datacon-full:$revision"
if ($LASTEXITCODE -ne 0) { throw '容器运行失败，请检查上方日志' }
Get-ChildItem $outputDir -Recurse -Filter predict.json
```

每个场景输出 `answers-<版本>/<场景>/predict.json`。`physical_id_set` 列出所选物理证据，`ta_physical_ids` 保存各战术引用的证据 ID。此示例禁用网络和模型调用，适合复查确定性检测链。带模型的历史分数另见各版本报告。

## 从源码构建

从本仓库根目录选择对应版本的构建上下文。首次构建需要获取 Dockerfile 中指定的系统与 Python 依赖。

```powershell
docker build -t datacon-source:7f8dbf9 ./versions/baseline-55.255
docker build -t datacon-source:493c50f ./versions/v26.1
```

历史报告中部分实验回执链接指向原 E 盘实验目录。公开或分发本仓库时，实验输入、账号凭据和运行产生的私有日志应保存在仓库之外。
