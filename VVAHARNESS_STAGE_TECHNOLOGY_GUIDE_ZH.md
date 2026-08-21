# vvaharness 各阶段核心技术与核心代码详解

> 面向初学者的源码导读，基于当前仓库代码整理。
>
> 阅读目标：不仅知道 S0～S11“做什么”，还要理解“为什么这样设计、数据怎样流动、关键代码在哪里、失败时系统如何降级”。

---

## 1. 先用一句话认识这个项目

`vvaharness` 是一个把**传统静态分析**与**大模型安全审计代理**组合起来的代码安全扫描工具。

可以把它想象成一家“软件安全体检中心”：

- S0～S3 负责收集资料、了解系统和分配检查任务；
- S4～S8 负责发现、复核、去重并串联漏洞；
- S9 负责生成标准化报告；
- S10 负责尝试修复；
- S11 负责复查修复质量。

它不是“把整个仓库一次性塞给大模型”。项目先用 AST、调用图、污点路径、文件清单等确定性技术缩小范围，再让不同角色的大模型做更需要语义理解的工作，最后再用规则与第二轮代理降低误报。

### 1.1 两个必须先知道的安全事实

1. 扫描结果是**待人工研判的候选漏洞**，不是已经被证明可以利用的漏洞。即使通过 S6 验证，也仍应由安全人员结合部署环境复核。
2. 当前默认配置会继续运行 S10 和 S11。S10 使用 `fix` 模式时会修改目标仓库代码，并写入 `security-remediation/`。如果只想检测、不想改代码，应使用：

```bash
vvaharness scan --repo /path/to/repo --application-id app-id --stop-after s9
```

默认行为可在 `vvaharness/config/profiles/default.yaml:312` 和 `vvaharness/config/profiles/default.yaml:338` 看到。

---

## 2. 初学者需要掌握的术语

| 术语 | 通俗解释 | 在本项目中的用途 |
|---|---|---|
| AST | 把源代码拆成一棵“语法树”。例如函数调用、变量、参数都是树节点 | 不只按文本搜索，而是按代码结构识别函数、调用和证据 |
| 调用图（Call Graph） | “函数 A 调用了函数 B”的关系图 | 找到从入口函数到危险函数可能经过哪些代码 |
| Source | 不可信数据进入系统的位置，如 HTTP 参数、消息队列、文件输入 | 污点路径的起点 |
| Sink | 数据到达后可能产生风险的位置，如执行 SQL、启动命令、写文件 | 污点路径的终点 |
| 污点分析（Taint Analysis） | 给外部数据涂上颜色，观察颜色能否一路流到危险位置 | 为疑似注入漏洞提供结构化数据流证据 |
| Entry Point | 系统入口，如路由、RPC 方法、消息消费者 | 决定攻击者可能从哪里进入 |
| Trust Boundary | 信任边界，如互联网到 API、普通用户到管理员功能 | 威胁建模时判断哪里发生权限或信任变化 |
| Chunk | 一份可独立审计的任务包，包含若干相关文件 | 防止一次给模型太多代码，并支持并行检查 |
| Finding | 一条候选漏洞记录 | S4 产生，之后经过过滤、验证、去重和排序 |
| DTO | 不同阶段交换数据时使用的结构化对象 | S10 把修复、证据和状态交给 S11 |
| SARIF | 静态分析结果的标准 JSON 格式 | 供 GitHub Code Scanning、IDE 或其他平台读取 |
| Checkpoint | 某阶段完成后保存的中间结果 | 失败后可以恢复，也便于审计一次扫描做了什么 |
| Agentic | 模型不只回答一次，还能按规则反复读取、搜索代码再给结论 | S1、S6、S10、S11 等阶段使用 |

### 2.1 Source → Sink 的最小例子

```python
def search(request):                       # Source：用户输入
    keyword = request.args["keyword"]
    sql = "SELECT * FROM item WHERE name='" + keyword + "'"
    return database.execute(sql)            # Sink：执行 SQL
```

如果工具能够建立下面的路径，就获得了比“代码中出现 `execute`”更强的证据：

```text
request.args["keyword"]
        ↓
keyword
        ↓
字符串拼接 sql
        ↓
database.execute(sql)
```

---

## 3. 总体架构与数据流

真正串起整条流水线的入口是：

- `vvaharness/orchestrator/scan.py:81` — `scan_repo(...)`

它负责加载配置、执行阶段、保存 checkpoint、处理降级、写报告，以及按配置进入修复和验证。

```mermaid
flowchart TD
    A["目标代码仓库"] --> AX["Auto-Step1：自动排除噪声"]
    AX --> S0["S0 静态种子：AST / 调用图 / 污点路径"]
    S0 --> S1["S1 仓库勘察：ContextPackage"]
    S1 --> S2["S2 威胁建模：ThreatModel"]
    S1 --> S3["S3 任务拆分：TaskManifest"]
    S2 --> S3
    S3 --> S4["S4 深度审计：候选 Finding"]
    S4 --> S5["S5 低成本预过滤"]
    S5 --> S6["S6 对抗式验证"]
    S6 --> S7["S7 确定性 + 语义去重"]
    S7 --> E["环境与 CVSS 丰富化"]
    E --> S8["S8 排序与攻击链合成"]
    S8 --> MD["Markdown 报告"]
    MD --> S9["S9 SARIF 2.1.0"]
    S9 -->|"默认开启"| S10["S10 修复代码与生成 DTO"]
    S10 -->|"默认开启"| S11["S11 多角色修复验证"]
```

### 3.1 最重要的中间数据对象

| 对象 | 产生阶段 | 主要内容 | 核心定义 |
|---|---|---|---|
| `SeedPackage` | S0 | 文件索引、调用关系、Source/Sink、污点路径 | `vvaharness/pipeline/stages/s0_seed.py:96` |
| `ContextPackage` | S1 | 全量文件清单、模块、入口、危险点、调用图、配置摘要 | `vvaharness/models.py:723` |
| `ThreatModel` | S2 | 资产、信任边界、攻击者、威胁、缓解措施 | `vvaharness/models.py:284` |
| `TaskManifest` | S3 | 多个带风险优先级的审计任务块 | `vvaharness/models.py:1200` |
| `Finding` | S4～S8 | 漏洞位置、类型、证据、置信度、CVSS、验证信息 | `vvaharness/models.py:1247` |
| `FinalReport` | S8 | 排序后的发现、攻击链、扫描健康度、丢弃统计 | `vvaharness/models.py:1399` |
| remediation DTO | S10 | 原漏洞、补丁、证据、状态和验证区 | `vvaharness/remediation_agent/` 与 `vvaharness/validation/models/` |

这些对象使用 Pydantic 校验。简单说，模型输出不能只是“看起来像 JSON”，字段名、字段类型和必填内容也要正确，否则会进入重试、丢弃或降级分支。

---

## 4. Auto-Step1：先把仓库里的噪声移开

> 它在扫描流程中早于 S0 执行，但名称沿用了“Step1 overlay”。它不是正式的 S0～S11 检测结果阶段。

### 4.1 通俗类比

审计一栋大楼前，先把仓库、编译产物、第三方依赖、图片和自动生成文件从平面图中标出来，避免检查员把大量时间花在不重要区域。

### 4.2 核心技术

- 使用模型快速调查仓库结构；
- 生成目录、扩展名和 glob 排除规则；
- 把规则保存成扫描工作区中的 overlay，再由 S1 文件遍历使用；
- 显式传入的 `--step1-config` 优先于自动结果。

### 4.3 核心代码

| 代码位置 | 作用 |
|---|---|
| `vvaharness/orchestrator/scan.py:157` 附近 | 决定是否运行自动排除并应用 overlay |
| `vvaharness/pipeline/stages/s1_autoexclude.py:241` — `run(...)` | 调查目标仓库并写出排除配置 |
| `vvaharness/config/profiles/default.yaml:138` | 默认配置、只读工具与预算 |

### 4.4 需要理解的边界

自动排除可以降低成本，但如果判断错误，也可能让某些代码不进入后续扫描。因此，扫描范围异常小时，应首先检查排除统计和 overlay，而不是修改扫描器源码。对不可信仓库，默认只允许 `Read`、`Glob`、`Grep`，没有给模型主机 Shell 权限。

---

## 5. S0 — 静态种子：先用代码结构找到可疑数据流

### 5.1 一句话与类比

S0 像“先画管道图”：找出水从哪里进入、经过哪些管道、最终是否流进危险排水口。

### 5.2 输入与输出

**输入**：目标仓库、支持的编程语言、S0 配置、可选 Source/Sink 规则包。

**输出**：`SeedPackage`，包含：

- 被扫描的文件及其语言；
- 函数、方法和调用边；
- 推断出的 Source 与 Sink；
- 从入口到危险点的污点候选路径；
- S0 的统计与诊断信息。

### 5.3 核心技术

#### 技术一：Tree-sitter AST

Tree-sitter 把不同语言的代码解析成统一风格的语法树。工具因此能知道 `foo(x)` 是函数调用，而不是注释或字符串中的普通文字。

`scan_file(...)` 会按语言插件提取函数定义、调用、参数和可能的污点传播信息：

- `vvaharness/pipeline/stages/callgraph_engine/_scan.py:2784`
- 文件索引结构：`vvaharness/pipeline/stages/callgraph_engine/_scan.py:164`

#### 技术二：Source/Sink 识别

S0 支持两种思路：

- `rules`：使用操作者提供的 YAML 规则匹配已知 API；
- `llm`：让模型在 AST 候选调用中判断哪些是 Source 或 Sink，再用置信度阈值过滤。

当前 `default.yaml` 在 `vvaharness/config/profiles/default.yaml:118` 配置为 `callgraph_detection: llm`，并可在结果不足时加入少量启发式规则。核心代码是：

- `vvaharness/pipeline/stages/callgraph_engine/_annotator.py:356` — `detect_specs(...)`
- `vvaharness/pipeline/stages/callgraph_engine/_annotator.py:296` — `supplement_with_heuristics(...)`
- `vvaharness/pipeline/stages/callgraph_engine/_rules.py:67` — `MatchSpec`

这里有一个值得源码读者留意的注释漂移：`vvaharness/orchestrator/scan.py:220` 附近仍把 S0 描述为“pure static, zero tokens”，但当前默认 profile 的 `llm` 标注模式确实会调用模型。理解实际行为时应以生效配置和 `detect_specs(...)` 的分支为准，而不要只看这段旧注释。

#### 技术三：调用图与污点路径

提取每个文件的调用关系后，图引擎把它们合并为仓库级调用图，再查找 Source 到 Sink 的可达路径：

- `vvaharness/pipeline/stages/callgraph_engine/_graph.py:1617` — `build_taint_paths(...)`

这比单纯搜索危险 API 更有价值。一个 `execute(sql)` 如果只接收固定 SQL，风险可能很低；如果它能从 HTTP 参数到达，优先级就会大幅提高。

### 5.4 执行过程

```text
筛选支持的语言
  → AST 扫描每个文件
  → 建立函数和调用索引
  → 通过规则或 LLM 标注 Source/Sink
  → 合并跨文件调用图
  → 搜索 Source→Sink 路径
  → 生成 SeedPackage
```

### 5.5 核心代码导航

| 代码位置 | 阅读重点 |
|---|---|
| `vvaharness/pipeline/stages/s0_seed.py:65` | 如何过滤 S0 支持的语言 |
| `vvaharness/pipeline/stages/s0_seed.py:160` | S0 总入口和失败策略 |
| `vvaharness/pipeline/stages/callgraph_engine/__init__.py:57` | 调用图引擎的总流程 |
| `vvaharness/pipeline/stages/callgraph_engine/_scan.py:2784` | 单文件 AST 扫描 |
| `vvaharness/pipeline/stages/callgraph_engine/_annotator.py:356` | Source/Sink 标注 |
| `vvaharness/pipeline/stages/callgraph_engine/_graph.py:1617` | 污点路径构建 |

### 5.6 简化伪代码

```python
def s0(repo):
    indices = [parse_ast(file) for file in supported_files(repo)]
    source_specs, sink_specs = detect_sources_and_sinks(indices)
    call_graph = connect_function_calls(indices)
    taint_paths = find_paths(call_graph, source_specs, sink_specs)
    return SeedPackage(indices, call_graph, taint_paths)
```

### 5.7 能力边界

- 静态分析不会真正运行程序，因此反射、动态导入、运行期生成代码会让调用图不完整；
- Python、Java、C# 的结构化污点信息更完整；其他已支持语言可能更偏向调用可达性；
- 当前不是完整的路径敏感 CFG 引擎，不能证明某条路径在所有分支条件下真实可达；
- 如果规则模式没有外部规则包，或 LLM 标注失败并配置为空回退，S0 可以产生空种子，后续 S1～S11 仍会继续。

---

## 6. S1 — 仓库勘察：构建统一的代码地图

### 6.1 一句话与类比

S1 像“城市测绘”：既要有官方地籍图（确定性文件遍历），又让调查员补充“这里实际上是入口、那里是配置中心”等语义信息。

### 6.2 输入与输出

**输入**：仓库、排除规则、可选 S0 种子、已知 CVE 和设计控制信息。

**输出**：`ContextPackage`，是后续阶段共同使用的“事实底座”，主要包括：

- `all_files`：实际存在且在扫描范围内的文件；
- `modules`：模块与职责；
- `entry_points`：外部入口；
- `unsafe_sinks`：危险操作；
- `call_graph`：函数/文件调用关系；
- `config_reps`：去重后的代表性配置；
- API 描述文件、语言、框架和调查备注。

### 6.3 核心技术

#### 技术一：确定性文件清单是“真相源”

S1 先真实遍历文件系统，而不是相信模型列出的文件。模型输出的路径随后必须映射回这份清单，幻觉出来的路径会被丢弃。

- `vvaharness/pipeline/stages/s1_preprocess.py:224` — `_walk_repo(...)`

这是很重要的防幻觉设计：模型可以帮助理解，但不能凭空创造仓库事实。

#### 技术二：配置文件结构去重

大型仓库可能有几百个相似的 `pom.xml`、工作流或部署配置。S1 按结构选择代表文件，减少后续上下文开销：

- `vvaharness/pipeline/stages/s1_preprocess.py:436` — `_dedup_configs(...)`

#### 技术三：Gap-fill

如果 S0 已经提供了足够强的文件、入口和污点证据，S1 可以减少昂贵的代理探索；如果种子太弱，就升级为 agentic 调查，让模型使用 `Read/Glob/Grep` 补足语义地图。

- `vvaharness/pipeline/stages/s1_preprocess.py:127` — `_should_escalate_gap_fill(...)`

#### 技术四：调用图补全与校验

S1 合并 S0 的调用图、模型调查结果和 AST 结果，并对文件路径做校验：

- `vvaharness/pipeline/stages/s1_preprocess.py:937` — `_supplement_call_graph(...)`

### 6.4 执行过程

```text
确定性遍历仓库
  → 识别语言、配置和 API 描述文件
  → 判断 S0 种子是否足够
  → 必要时让只读代理探索仓库
  → 解析模型 JSON
  → 用真实文件清单过滤模型路径
  → 合并 S0 的入口、Sink、调用图和污点信息
  → 生成 ContextPackage
```

### 6.5 核心代码导航

| 代码位置 | 阅读重点 |
|---|---|
| `vvaharness/pipeline/stages/s1_preprocess.py:1136` | S1 总入口 |
| `vvaharness/pipeline/stages/s1_preprocess.py:224` | 文件遍历和排除策略 |
| `vvaharness/pipeline/stages/s1_preprocess.py:436` | 配置代表样本去重 |
| `vvaharness/pipeline/stages/s1_preprocess.py:937` | 调用图合并与补全 |
| `vvaharness/models.py:723` | `ContextPackage` 的字段和校验规则 |

### 6.6 简化伪代码

```python
def s1(repo, seed):
    real_files = walk_repo(repo)
    configs = deduplicate_similar_configs(real_files)
    survey = agent_survey(repo) if seed_is_weak(seed) else {}
    survey = keep_only_real_paths(survey, real_files)
    return ContextPackage.merge(real_files, configs, seed, survey)
```

### 6.7 失败与降级

如果模型返回空内容或错误 JSON，S1 仍能用确定性遍历结果构建基础上下文。代价是模块职责、入口语义等信息可能不完整，但不会因为一次模型格式错误就把整个扫描直接终止。

---

## 7. S2 — 威胁建模：先想清楚“谁会攻击什么”

### 7.1 一句话与类比

S2 像安全架构师看建筑图：先标出金库、入口、内外网边界和可能的攻击者，再决定重点检查哪里。

### 7.2 输入与输出

**输入**：S1 的上下文、README/SECURITY/架构文档、依赖清单、API 描述、已知 CVE、设计控制、可选 CMDB 应用资料。

**输出**：`ThreatModel`，包含资产、信任边界、攻击者假设、按风险排序的威胁和缓解措施。

### 7.3 核心技术

#### 技术一：证据受限的提示词

S2 不只问模型“这个项目有什么威胁”，而是先收集仓库证据：

- `vvaharness/pipeline/stages/s2_threatmodel.py:216` — `_gather_evidence(...)`

提示词中的文件数量、模块、入口、配置、API 文档都有上限，避免大型仓库把上下文窗口塞满。

#### 技术二：按项目类型注入最低威胁基线

`baseline: auto` 会判断仓库更接近 Web、移动端、IaC 等哪类系统，再加入 OWASP、CWE、MASVS 等最低检查思路，防止模型只关注最显眼的风险：

- `vvaharness/pipeline/stages/s2_threatmodel.py:186` — `_baseline_block(...)`

#### 技术三：结构化威胁模型

模型结果必须通过 `ThreatModel.model_validate(...)`，并受 `max_threats` 限制。后续 S3 能直接消费结构化威胁，而不需要重新理解一篇自然语言报告。

### 7.4 核心代码导航

| 代码位置 | 阅读重点 |
|---|---|
| `vvaharness/pipeline/stages/s2_threatmodel.py:544` | 收集证据、调用模型、解析和截断威胁 |
| `vvaharness/pipeline/stages/s2_threatmodel.py:216` | 仓库证据如何进入提示词 |
| `vvaharness/pipeline/stages/s2_threatmodel.py:186` | 威胁基线选择 |
| `vvaharness/models.py:284` | `ThreatModel` 数据结构 |

### 7.5 简化伪代码

```python
def s2(context):
    evidence = gather_docs_manifests_apis(context)
    baseline = choose_security_baseline(evidence)
    raw = llm("根据证据和基线建立威胁模型", evidence, baseline)
    return ThreatModel.validate(parse_json(raw))
```

### 7.6 失败与降级

在总编排器中，S2 失败会记录警告并把威胁模型设为空，S3 仍可依靠 S1 上下文、污点路径和 catch-all 机制继续覆盖代码。因此，S2 主要提升“风险排序和检查方向”，而不是扫描能否继续的单点故障。

---

## 8. S3 — 任务分解：把大仓库切成可审计的小任务

### 8.1 一句话与类比

S3 像项目经理：不能让一名审计员一次看完整座城市，而是把“支付流程”“登录模块”“加密检查”“剩余街区”分成明确任务包。

### 8.2 输入与输出

**输入**：`ContextPackage` 和可选 `ThreatModel` 信息。

**输出**：`TaskManifest`，其中每个 `Chunk` 包含文件、风险主题、优先级、语言、相关入口/Sink 和审计提示。

### 8.3 核心技术

#### 技术一：LLM 风险分块

模型根据模块、入口、危险点和调用边提出高风险任务块。为了控制上下文，S3 先通过 `ast_context_view(...)` 截取有代表性的前沿视图。

#### 技术二：确定性覆盖兜底

S3 不完全相信模型的分块。它会：

1. 把模型路径映射到 `ctx.all_files`，丢弃不存在的文件；
2. 从污点路径生成高优先级 `taint-*` 块；
3. 将过大的任务按 LOC 或 token 预算拆开；
4. 把所有未覆盖文件装进 `catchall-*` 块；
5. 对未被覆盖的威胁面补 `threat-fallback-*` 块。

关键代码：

- 污点任务：`vvaharness/pipeline/stages/s3_decompose.py:681`
- 超大任务拆分：`vvaharness/pipeline/stages/s3_decompose.py:962`
- 兜底覆盖：`vvaharness/pipeline/stages/s3_decompose.py:1211`
- 威胁面兜底：`vvaharness/pipeline/stages/s3_decompose.py:456`

#### 技术三：专家视角任务

默认会按仓库内容加入专项任务，例如：

- `crypto`：加密、密钥和随机数；
- `logic-bug`：业务逻辑与状态机；
- `access-control`：认证和授权；
- `batch-etl`：批处理、数据管道；
- `iac`：Terraform、Kubernetes、Docker、工作流等。

相关代码：

- `vvaharness/pipeline/stages/s3_decompose.py:1288` — `_add_specialist_chunks(...)`
- `vvaharness/pipeline/stages/s3_decompose.py:1409` — `_gate_specialists(...)`

只有仓库中出现相关证据时，某些专家任务才会启用，避免对纯前端项目硬做 Kubernetes 检查。

### 8.4 执行过程

```text
压缩 S1 上下文为提示词前沿
  → LLM 提出风险任务块
  → 解析失败时创建空任务表
  → 校验并规范化文件路径
  → 加入污点任务块
  → 拆分过大任务
  → 加入 catch-all 覆盖块
  → 加入专家任务块
  → 加入威胁面兜底块
  → 生成 TaskManifest
```

### 8.5 核心代码导航

| 代码位置 | 阅读重点 |
|---|---|
| `vvaharness/pipeline/stages/s3_decompose.py:78` | S3 总流程及模型失败后的确定性降级 |
| `vvaharness/pipeline/stages/s3_decompose.py:1091` | 从调用图计算可达文件 |
| `vvaharness/pipeline/stages/s3_decompose.py:681` | 污点路径如何变成任务块 |
| `vvaharness/pipeline/stages/s3_decompose.py:1211` | 如何保证未分配文件也被覆盖 |
| `vvaharness/models.py:1200` | `TaskManifest` 结构 |

### 8.6 简化伪代码

```python
def s3(context):
    manifest = try_llm_decompose(context) or empty_manifest()
    normalize_to_real_files(manifest, context.all_files)
    add_taint_chunks(manifest, context)
    split_oversize_chunks(manifest)
    add_catchall_for_uncovered_files(manifest, context)
    add_specialist_chunks(manifest, context)
    add_threat_fallback_chunks(manifest, context)
    return manifest
```

### 8.7 为什么这一阶段很关键

大模型上下文再大，也不等于能同时认真审计几十万行代码。S3 同时解决三个问题：

- **覆盖率**：catch-all 保证代码不会只因模型漏分而完全消失；
- **注意力**：高风险块先审计，相关代码放在一起；
- **并发性**：不同块可在 S4 并行执行。

---

## 9. S4 — 深度审计：在代码块中提出候选漏洞

### 9.1 一句话与类比

S4 像多名安全审计员分别检查自己的楼层，并提交“可能有问题”的详细工单。

### 9.2 输入与输出

**输入**：S3 的任务块、S1 代码地图、相关源代码、邻居函数、调用图切片、污点路径切片。

**输出**：候选 `Finding` 列表。每条发现通常包含漏洞类别、CWE、文件与行号、Source/Sink 证据、攻击场景、修复建议和模型自评置信度。

### 9.3 核心技术

#### 技术一：上下文切片，而不是盲目塞代码

每个任务会加载：

- 任务自己的代码：`_load_chunk_code(...)`；
- 与任务有关的调用图：`_load_graph_slice(...)`；
- 与任务有关的污点路径：`_load_taint_slice(...)`；
- 跨任务调用者/被调用者附近的少量源码。

代码位置分别是：

- `vvaharness/pipeline/stages/s4_deepdive.py:966`
- `vvaharness/pipeline/stages/s4_deepdive.py:1010`
- `vvaharness/pipeline/stages/s4_deepdive.py:1151`

这相当于给审计员“案发现场 + 上下游关系”，而不是整本电话簿。

#### 技术二：多次运行与投票

`_effective_runs(...)` 决定每个普通任务实际运行次数和最低票数。SDK 类后端可以通过温度产生不同采样，多轮中使用规范键把同一问题归组，达到票数才保留。

但默认 profile 的 S4 使用 CLI，无法可靠控制采样温度，所以配置为 `runs: 1`、`vote_threshold: 1`。这时不是“多人投票”，真正的第二道判断主要由 S6 完成。

#### 技术三：并行审计

`run(...)` 用线程池并行处理多个 chunk，默认 `parallel: 5`。并行单位是任务块，不会让同一个代码文件被线程并发修改，因为 S4 全程只读。

#### 技术四：结构化发现与跨块合并

每轮输出被解析成 `Finding`。格式错误的单条结果可以丢弃而不破坏整个任务；之后按文件、漏洞类型和行号桶合并跨块重复项。

### 9.4 核心代码导航

| 代码位置 | 阅读重点 |
|---|---|
| `vvaharness/pipeline/stages/s4_deepdive.py:220` | 并发调度所有任务块 |
| `vvaharness/pipeline/stages/s4_deepdive.py:375` | 一个任务块的多轮审计与投票 |
| `vvaharness/pipeline/stages/s4_deepdive.py:464` | 单轮模型调用和 Finding 解析 |
| `vvaharness/pipeline/stages/s4_deepdive.py:166` | 后端能力如何影响实际投票次数 |
| `vvaharness/pipeline/stages/s4_deepdive.py:447` | 跨任务块合并 |
| `vvaharness/models.py:1247` | `Finding` 数据模型 |

### 9.5 简化伪代码

```python
def audit_one_chunk(chunk, context):
    code = load_code(chunk)
    graph = load_related_graph(chunk, context)
    taint = load_related_taint(chunk, context)
    runs = [llm_security_review(code, graph, taint) for _ in range(N)]
    return findings_with_enough_votes(runs)

def s4(chunks, context):
    findings = parallel_map(audit_one_chunk, chunks)
    return collapse_cross_chunk_duplicates(findings)
```

### 9.6 失败与边界

- 单个 chunk 失败会记录结果状态，不必然终止其他 chunk；
- 每轮只保留置信度最高的有限条结果，控制“模型一口气报告几十个低质量问题”；
- 模型仍可能误解框架行为、运行时权限和环境配置，所以 S4 的输出只是候选，必须经过 S5/S6。

---

## 10. S5 — 预过滤：先用便宜规则挡掉明显误报

### 10.1 一句话与类比

S5 像机场安检第一道闸机：明显不符合条件的先拦下，不要让昂贵的人工复核资源浪费在假工单上。

### 10.2 输入与输出

**输入**：S4 候选发现。

**输出**：通过基本证据门槛、值得交给 S6 的发现。

### 10.3 核心技术

S5 的大部分判断是确定性的：

1. 文件必须真实存在于 S1 的清单中；
2. 默认过滤测试、mock、示例等低价值路径，但秘密泄露类发现例外；
3. 自评置信度必须达到 `min_pre_confidence`；
4. 若配置 `require_evidence: true`，必须有 Source 与 Sink 证据；
5. 使用 AST 信息回填已有证据的精确行号；
6. 先做一次低成本的行号级重复项折叠；
7. 候选数量很大时，可提前调用 S7 的语义去重以节省 S6 成本。

一个值得注意的设计是：AST 回填只能完善已有证据，不能在证据完全缺失时“制造”一条 Source/Sink 链，从而绕过证据门槛。

### 10.4 核心代码导航

| 代码位置 | 阅读重点 |
|---|---|
| `vvaharness/pipeline/stages/s5_prefilter.py:154` | 全部预过滤门槛及丢弃原因 |
| `vvaharness/pipeline/stages/s5_prefilter.py:107` | AST 证据回填 |
| `vvaharness/pipeline/stages/s7_dedup.py:201` | S5 复用的确定性预去重 |
| `vvaharness/config/profiles/default.yaml:284` 附近 | 默认置信度与证据要求 |

### 10.5 简化伪代码

```python
def s5(findings, context):
    keep = []
    for finding in findings:
        if finding.file not in context.all_files:
            continue
        if is_low_value_test_path(finding) and not is_secret(finding):
            continue
        if finding.confidence < threshold:
            continue
        if require_evidence and not has_source_and_sink(finding):
            continue
        keep.append(ast_backfill(finding))
    return cheap_deduplicate(keep)
```

### 10.6 为什么不用模型解决所有过滤

文件是否存在、行号是否接近、字段是否缺失，代码规则比模型更快、更便宜、也更可重复。项目把模型留给需要理解业务语义的判断，是混合架构的一个核心思想。

---

## 11. S6 — 对抗式验证：让第二位审计员尝试推翻结论

### 11.1 一句话与类比

S4 是“发现可疑线索”，S6 是“质检员站在反方，专门寻找这条漏洞不成立的理由”。

### 11.2 输入与输出

**输入**：通过 S5 的每一条候选发现、源码、入口、调用图、污点证据和设计控制。

**输出**：通过验证的发现，以及 `TRUE_POSITIVE`、`FALSE_POSITIVE`、`UNCONFIRMED`、`VERIFY_ERROR` 等状态信息。

### 11.3 核心技术

#### 技术一：每条发现独立验证

S6 为每个 finding 创建单独的验证任务。验证代理可以使用只读的 `Read/Glob/Grep` 自己追踪代码，而不是只看 S4 的摘要。

它要检查的问题包括：

- Source 真的是攻击者可控的吗？
- Source 到 Sink 的数据是否被验证、编码或参数化？
- 调用路径在真实入口下是否可达？
- 已有权限控制或设计控制是否阻断攻击？
- 漏洞影响和 CVSS 是否合理？

#### 技术二：严格解析 verdict

模型需要给出机器可解析的 verdict、置信度和 CVSS。解析入口是：

- `vvaharness/pipeline/stages/s6_verify.py:388` — `_parse_verdict(...)`

无法解析不会被当作“假阳性”，而是 `VERIFY_ERROR`。这是保守设计：系统不能因为验证器格式错误就宣称漏洞不存在。

#### 技术三：置信度门槛与熔断

只有 `TRUE_POSITIVE` 且验证置信度达到配置门槛的发现才继续。验证任务并行运行；若连续出现大量 guardrail 阻断且没有成功结果，阶段会快速失败，避免无限消耗。

#### 技术四：CVSS 3.1

验证器输出 CVSS vector，确定性代码再计算分数和严重度：

- `vvaharness/report/cvss.py:43` — `score(...)`
- `vvaharness/report/cvss.py:71` — 严重度映射

### 11.4 核心代码导航

| 代码位置 | 阅读重点 |
|---|---|
| `vvaharness/pipeline/stages/s6_verify.py:124` | 并发验证、状态统计和置信度门槛 |
| `vvaharness/pipeline/stages/s6_verify.py:212` | 单条 Finding 的提示词、工具和验证流程 |
| `vvaharness/pipeline/stages/s6_verify.py:388` | 文本 verdict 解析 |
| `vvaharness/config/profiles/default.yaml:291` 附近 | 默认并发、置信度和只读工具 |

### 11.5 简化伪代码

```python
def verify_one(finding, context):
    raw = read_only_agent("尝试证明该漏洞不成立", finding, context)
    verdict, confidence, cvss = parse_verdict(raw)
    if verdict == "TRUE_POSITIVE" and confidence >= min_confidence:
        return finding.with_verification(verdict, confidence, cvss)
    return None
```

### 11.6 能力边界

S6 仍然主要基于静态代码语义。它没有自动搭建生产环境，也不能证明 WAF、网关策略或运行时数据一定与代码假设相同。因此“通过 S6”表示证据更充分，不等于完成真实渗透测试。

---

## 12. S7 — 去重：把同一个根因的多张工单合并

### 12.1 一句话与类比

同一根漏水管可能让一楼、二楼和地下室都出现水渍。S7 的目标是保留“漏水根因”，同时记录其他出现位置，而不是把三处水渍当成三个独立根因。

### 12.2 输入与输出

**输入**：S6 验证通过的发现。

**输出**：规范化的唯一发现列表，重复位置记录在主发现的附加位置中。

### 12.3 两层去重技术

#### 第一层：确定性去重

按照文件、漏洞类别、CWE 与行号距离合并明显重复项。逻辑漏洞的合并更保守，需要更明确的 CWE 一致性，避免把同一函数中的两个业务缺陷错当成一个。

- `vvaharness/pipeline/stages/s7_dedup.py:201` — `prefilter(...)`

#### 第二层：语义去重

对规则无法确定的项，模型结合摘要、根因、Source/Sink 和紧凑调用图判断是否属于同一漏洞。模型调用失败时，系统保留确定性结果，不丢失所有发现。

- `vvaharness/pipeline/stages/s7_dedup.py:291` — `_semantic_dedup(...)`

### 12.4 核心代码导航

| 代码位置 | 阅读重点 |
|---|---|
| `vvaharness/pipeline/stages/s7_dedup.py:229` | 确定性和语义去重的总流程 |
| `vvaharness/pipeline/stages/s7_dedup.py:201` | 行号/CWE 规则 |
| `vvaharness/pipeline/stages/s7_dedup.py:291` | 模型语义分组 |
| `vvaharness/config/profiles/default.yaml:302` 附近 | 行号容差和语义去重开关 |

### 12.5 简化伪代码

```python
def s7(findings):
    obvious_unique, ambiguous = deterministic_group(findings)
    semantic_groups = llm_group_same_root_cause(ambiguous)
    return choose_canonical_and_keep_other_locations(
        obvious_unique + semantic_groups
    )
```

### 12.6 一个容易犯的错误

“相同行附近”不一定就是同一漏洞。例如同一个控制器方法里，第一条语句存在越权，第二条语句存在 SQL 注入。项目通过漏洞类别、CWE 和较小行号容差减少这种过度合并。

---

## 13. 环境丰富化：在 S7 与 S8 之间加入业务影响

这不是编号阶段，但会影响最终优先级。

`vvaharness/orchestrator/enrich_findings.py:39` 的 `_enrich_findings(...)` 会结合：

- S6 的 CVSS 基础分；
- 可选 CMDB 中的应用暴露面、业务关键性等；
- 进攻价值或利用优先级；
- 设计控制和外部上下文。

通俗地说，相同的 SQL 注入如果出现在“公网支付接口”和“隔离实验环境的小工具”中，修复优先级不应完全相同。基础漏洞属性和业务环境属性被分开保存，避免把业务推断伪装成漏洞本身的技术严重度。

---

## 14. S8 — 攻击链与最终排序：把散点问题还原成攻击故事

### 14.1 一句话与类比

一张遗失的访客卡和一扇没锁的资料室门，单独看都可能只是中风险；组合起来却可能让攻击者拿到机密。S8 就是在寻找这种“漏洞组合”。

### 14.2 输入与输出

**输入**：去重并丰富化后的发现、系统入口、调用关系、威胁模型和扫描统计。

**输出**：`FinalReport`，包含：

- 最终排序的发现；
- 可能的多步攻击链；
- 每个问题的严重度、CVSS、影响和修复建议；
- 扫描中被丢弃或降级的统计；
- 报告健康信息。

### 14.3 核心技术

#### 技术一：攻击链合成

模型从攻击者视角判断多个发现是否能依次衔接，例如：

```text
弱认证 → 读取普通用户资料 → IDOR 横向访问 → 获取管理员标识 → 越权管理接口
```

链条必须引用已经存在的 finding，而不是凭空添加新漏洞。

#### 技术二：严重度锚定

最终严重度优先依赖 CVSS 和环境丰富化信息。模型负责解释与串联，不应随意覆盖确定性分值。

#### 技术三：保留发现的降级报告

如果 S8 模型调用失败、JSON 解析失败或返回无法映射的 finding，系统生成未排序的降级报告，保留 S7 的发现：

- `vvaharness/pipeline/stages/s8_chain.py:254` — `_unranked_report(...)`

这比“最后一次模型调用失败，前面所有工作都消失”更可靠。

### 14.4 核心代码导航

| 代码位置 | 阅读重点 |
|---|---|
| `vvaharness/pipeline/stages/s8_chain.py:134` | 攻击链模型调用和异常降级 |
| `vvaharness/pipeline/stages/s8_chain.py:294` | 将模型结果重新映射到真实 Finding |
| `vvaharness/pipeline/stages/s8_chain.py:254` | 无模型结果时如何保留报告 |
| `vvaharness/models.py:1399` | `FinalReport` 结构与 Markdown 输出能力 |

### 14.5 简化伪代码

```python
def s8(findings, context):
    try:
        strategy = llm_rank_and_build_chains(findings, context)
        return hydrate_only_known_findings(strategy, findings)
    except Exception:
        return FinalReport.unranked(findings, degraded=True)
```

### 14.6 能力边界

攻击链是基于代码和模型推理得到的假设链，需要结合网络可达性、身份权限、部署配置和真实测试确认。它适合帮助排查优先级，不应直接写成“攻击已成功”。

---

## 15. S9 — 报告标准化：从 Markdown 转成 SARIF 2.1.0

### 15.1 一句话与类比

S8 写的是适合人阅读的“体检报告”，S9 再把它转换成各类安全平台都能识别的“标准电子病历”。

### 15.2 一个特殊点：S9 没有独立的 `s9_*.py`

S9 由总编排器直接驱动：

1. `FinalReport.to_markdown()` 生成 Markdown；
2. 写盘前做敏感信息脱敏；
3. 再解析 Markdown；
4. 映射成 SARIF 2.1.0。

入口位于：

- `vvaharness/orchestrator/scan.py:425` 附近 — Markdown 写出；
- `vvaharness/orchestrator/scan.py:436` 附近 — S9/SARIF；
- `vvaharness/report/enrich.py:1043` — `md_to_sarif(...)`。

### 15.3 核心技术

SARIF 文件会组织：

- `rules`：漏洞规则、CWE 和帮助信息；
- `results`：文件、行号、严重度、消息和属性；
- `taxonomies`：CWE 分类；
- `toolExecutionNotifications`：扫描失败、降级或健康信息。

核心转换代码：

- `vvaharness/report/enrich.py:708` — 从 Markdown 解析 finding；
- `vvaharness/report/enrich.py:887` — 生成 SARIF；
- `vvaharness/report/enrich.py:1043` — 完整转换入口。

### 15.4 简化伪代码

```python
markdown = redact(report.to_markdown())
write(markdown_path, markdown)
findings = parse_markdown_findings(markdown_path)
sarif = generate_sarif(findings, scan_health)
write(sarif_path, sarif)
```

### 15.5 设计取舍

“先写 Markdown，再重新解析为 SARIF”保证两种报告来源一致，但也带来耦合：如果 Markdown 标题或字段格式变化，解析器也必须同步更新。更长期的理想结构通常是让 Markdown 与 SARIF 都直接从 `FinalReport` 生成，不过当前代码选择 Markdown 作为 S9 的中间表示。

---

## 16. S10 — 自动修复：从发现生成并应用最小补丁

### 16.1 一句话与类比

S10 像维修技师：读取体检工单、找到故障位置、根据维修手册做最小修改，并把修改前后证据装进一个标准档案袋。

### 16.2 输入与输出

**输入**：S8/S9 报告中的发现、目标仓库、修复策略和 playbook。

**输出**：

- 可能被修改的目标源码；
- `<repo>/security-remediation/<NN_slug>/remediate_report.json`；
- `evidence/triage.json`；
- `summary.md`；
- `diff.patch`；
- 报告中的修复状态摘要。

### 16.3 核心流程

1. 按 CVSS 选择 top-N，默认最多 5 条；
2. 将扫描 finding 转为修复代理需要的结构；
3. 查找匹配 CWE、语言和框架的修复 playbook；
4. 执行策略前置检查；
5. 修复代理使用 `Read/Glob/Grep/Edit/Write` 检查并修改目标；
6. 生成 diff 和结构化 DTO；
7. 策略后置检查 diff；
8. 如果修改了禁止路径，回滚被禁止的编辑；
9. 为每条 finding 保存独立 checkpoint，单条失败不阻断其他修复。

### 16.4 核心技术

#### 技术一：最小补丁与专用 playbook

修复并不是一句通用的“请修复漏洞”。系统会按漏洞类别、语言和框架选择更具体的说明，例如 SQL 注入优先参数化查询，路径遍历优先规范化并限制根目录。

- `vvaharness/remediation_agent/plugin_runner/run.py:33` — `apply_plugin(...)`

#### 技术二：策略门（Policy Gate）

策略上下文决定哪些路径可改、哪些操作被禁止，并在修改后检查实际 diff：

- `vvaharness/remediation_agent/policy/context.py:91` — `build_context(...)`
- `vvaharness/remediation_agent/policy_gate/gate.py:50` — `RemediationGate`

这是“代理能写文件”时非常关键的安全边界。默认不给 Bash，文件工具也被限制在目标仓库内。

#### 技术三：逐发现隔离

每条漏洞有独立目录、状态和证据。即使第 2 条修复失败，第 1 条结果仍然可以保存，第 3 条也能继续。

### 16.5 核心代码导航

| 代码位置 | 阅读重点 |
|---|---|
| `vvaharness/orchestrator/scan.py:552` | 扫描内 S10 的选择、调用和报告回填 |
| `vvaharness/remediation_agent/runner.py:115` | 批量处理 finding |
| `vvaharness/remediation_agent/runner.py:68` | 单条 finding 的修复入口 |
| `vvaharness/remediation_agent/plugin_runner/run.py:33` | 模型修复会话和产物 |
| `vvaharness/remediation_agent/policy/context.py:91` | 构建策略上下文 |
| `vvaharness/remediation_agent/policy_gate/gate.py:50` | 修复前后策略检查 |
| `vvaharness/config/profiles/default.yaml:312` | 默认启用、top-N、工具和策略开关 |

### 16.6 简化伪代码

```python
def s10(report, repo):
    for finding in top_by_cvss(report.findings, n=5):
        policy = build_policy_context(repo)
        if not policy.precheck(finding):
            continue
        before = snapshot(repo)
        agent_apply_minimal_fix(finding, repo)
        diff = make_diff(before, repo)
        if not policy.postcheck(diff):
            revert_forbidden_changes(diff)
        write_remediation_dto(finding, diff)
```

### 16.7 必须人工复核的原因

“代码能被修改”不等于“修复正确”：

- 补丁可能改变业务行为；
- 可能只修复了一个实例；
- 可能引入性能或兼容性问题；
- 项目并不知道生产环境的全部约束。

因此 S10 产物应进入正常的代码审查和测试流程，而不是自动视为可直接发布。

---

## 17. S11 — 修复验证：多角色检查补丁是否真正解决问题

### 17.1 一句话与类比

S10 是维修，S11 是验收：架构师检查方案是否合理，渗透测试员尝试绕过，必要时再检查跨仓库的一致性。

### 17.2 输入与输出

**输入**：S10 的 `remediate_report.json`、`diff.patch`、证据和已经应用补丁的代码工作区。

**输出**：

- 每个修复的四项 gate 结论；
- 总分与 `Fixed`、`Partially Fixed`、`Not Fixed` 或 `Unverifiable`；
- 证据、剩余风险和建议；
- 回写后的 remediation DTO 状态。

### 17.3 验证流水线

```text
发现可验证 DTO
  → 建立 Manifest
  → 确认补丁已经应用
  → 创建临时只读审查工作区
  → 启动多角色代理
  → 收集并规范化结果
  → 确定性评分
  → 回写 DTO
  → 清理临时工作区
```

### 17.4 多角色代理

- `security-architect`：检查根因、数据流、设计质量与覆盖；
- `penetration-tester`：从真实利用和绕过角度挑战修复；
- `cross-repo-analyzer`：只有输入涉及两个或更多仓库时才加入，检查跨仓库一致性。

角色提示位于 `vvaharness/validation/subagents/`。无论后端是 Claude Agent SDK 还是默认 DeepAgents，角色对代码都只有 `Read/Grep/Glob` 权限，不能编辑补丁。

### 17.5 四个确定性评分 Gate

| Gate | 权重 | 通俗问题 |
|---|---:|---|
| `root_cause` | 0.43 | 是否真的修复了漏洞根因，而不是遮住表面症状？ |
| `instance_coverage` | 0.2467 | 同类受影响位置是否都覆盖了？ |
| `no_new_vulnerabilities` | 0.1867 | 修复是否引入了新的安全问题？ |
| `security_best_practices` | 0.1366 | 是否使用框架推荐的安全写法？ |

权重和阈值定义在 `vvaharness/validation/constants/scoring.py:22`：

- 总分 `>= 0.80`：候选 `Fixed`；
- 总分 `>= 0.50`：`Partially Fixed`；
- 更低：`Not Fixed`。

还有比总分更重要的安全约束：关键 gate 缺失、重复或不可评估时可能直接得到 `Unverifiable`；关键 gate 为 partial/fail 时，即使数字很高，也不能轻易判为 `Fixed`。

### 17.6 核心代码导航

| 代码位置 | 阅读重点 |
|---|---|
| `vvaharness/pipeline/stages/s11_validate.py:28` | 扫描流水线到验证子系统的薄封装 |
| `vvaharness/orchestrator/scan.py:629` | 扫描内 S11 的预算与调用 |
| `vvaharness/validation/cli/_run.py:276` | 独立/扫描内验证总入口 |
| `vvaharness/validation/cli/_run.py:126` | 单个修复的完整生命周期 |
| `vvaharness/validation/ingest/manifest_builder.py:23` | DTO 转验证 Manifest |
| `vvaharness/validation/execution/pipeline.py:47` | 执行验证计划 |
| `vvaharness/validation/session/launcher.py:448` | 启动代理会话和选择后端 |
| `vvaharness/validation/io/result_collector.py:146` | 收集、规范化和丰富结果 |
| `vvaharness/validation/scoring/_engine.py:182` | 确定性 gate 评分与封顶规则 |
| `vvaharness/validation/io/dto_writeback.py:129` | 将验证结果安全回写 DTO |

### 17.7 简化伪代码

```python
def s11(remediation_dto, patched_repo):
    assert_patch_is_applied(remediation_dto, patched_repo)
    workspace = create_temporary_review_workspace(patched_repo)
    reviews = run_read_only_personas(workspace, remediation_dto)
    gates = normalize_four_gates(reviews)
    verdict = deterministic_weighted_score(gates)
    write_back_validation(remediation_dto, verdict, reviews)
    cleanup(workspace)
```

### 17.8 最重要的能力边界

当前 S11 是**基于代码语义和补丁证据的代理审查**，不会自动构建、启动或执行目标项目，也不会替代单元测试、集成测试、动态扫描和真实渗透测试。

因此：

- `Fixed` 表示多角色静态审查和规则评分认为修复充分；
- 它不等价于“编译一定通过”；
- 也不等价于“生产环境中已无法利用”。

---

## 18. 贯穿所有阶段的核心工程技术

### 18.1 统一模型后端路由

S0 的可选标注、S1～S8 的模型调用，以及 S10/S11 的不同后端都经过统一分发层：

- `vvaharness/backends/llm.py:50` — `resolve(...)`：解析 `via`、模型 ID 和选项；
- `vvaharness/backends/llm.py:83` — `prompt(...)`：单轮结构化请求；
- `vvaharness/backends/llm.py:100` — `agentic(...)`：可调用工具的代理请求。

这样阶段代码只表达“我要威胁模型”或“我要代理读代码”，不用把 Claude CLI、SDK、OpenAI 兼容接口的细节写进每个阶段。

### 18.2 只读本地工具与路径沙箱

模型能读文件并不意味着可以读整台电脑：

- `vvaharness/backends/localtools.py:63` — `_jail(...)` 把路径限制在目标根目录；
- `vvaharness/backends/localtools.py:273` — `execute(...)` 实现受控工具调用。

默认检测和验证阶段不给 Bash；S10 即使能写，也使用受限的 Edit/Write，并受策略门保护。这是抵抗仓库内 prompt injection 的关键措施之一。

### 18.3 Pydantic 结构化校验

核心中间对象都继承 Pydantic `BaseModel`。它解决三类问题：

- 模型输出缺字段时尽早发现；
- 字符串、数字、列表类型错误时统一处理；
- 不同阶段通过明确 DTO 交接，减少“靠自然语言猜字段”。

可从 `vvaharness/models.py:284`、`:723`、`:1200`、`:1247`、`:1399` 顺着阅读。

### 18.4 Checkpoint 与 SQLite

阶段结果会序列化并保存，核心入口：

- `vvaharness/orchestrator/checkpoints.py:124` — `save_ckpt(...)`；
- `vvaharness/orchestrator/checkpoints.py:156` — `load_ckpt(...)`；
- `vvaharness/orchestrator/store.py:185` — 数据库路径；
- `vvaharness/orchestrator/store.py:195` — SQLite 连接。

它的价值类似游戏存档：长时间扫描在后半段失败时，不一定需要重新支付前面所有模型成本。同时 checkpoint 不放在被扫描仓库中，降低目标仓库污染和不可信文件干扰恢复流程的风险。

### 18.5 敏感信息脱敏

代码、模型响应和错误信息都可能包含 token、密钥或连接串。项目在日志、本地工具输出以及 Markdown/SARIF 写出边界进行脱敏。理解这类系统时要注意：安全扫描器本身也会接触高度敏感的数据，报告安全和漏洞检测同样重要。

### 18.6 失败降级而不是“一错全丢”

多个阶段都有有意识的降级路径：

- S0 可以输出空种子，S1 继续；
- S2 失败，S3 仍可按代码事实分块；
- S3 模型失败，taint/catch-all/specialist 继续保证覆盖；
- S7 语义去重失败，保留确定性结果；
- S8 失败，保留未排序 findings；
- S10 按 finding 隔离失败；
- S11 失败会写明确状态，并允许合适状态重新验证。

这体现了一个重要工程原则：**模型是可能超时、限流、返回坏格式的外部依赖，不能把它当成永不失败的普通函数。**

---

## 19. 用 SQL 注入例子串起 S0～S11

假设仓库有如下调用：

```text
HTTP /search
  → controller.search(request.keyword)
  → service.find(keyword)
  → repository.raw_query("..." + keyword)
```

各阶段可能这样工作：

| 阶段 | 对这个例子做什么 |
|---|---|
| Auto-Step1 | 排除 `node_modules/`、构建产物等噪声 |
| S0 | 识别 HTTP 参数为 Source、`raw_query` 为 Sink，构建调用和污点路径 |
| S1 | 确认文件真实存在，识别 `/search` 入口、模块和框架 |
| S2 | 判断搜索接口跨越互联网信任边界，数据库是高价值资产 |
| S3 | 把控制器、服务、仓储层放进同一个高优先级 taint chunk |
| S4 | 模型阅读代码，提出 SQL 注入候选并给出具体 Source/Sink 行号 |
| S5 | 检查证据完整、路径真实、置信度足够，过滤低质量候选 |
| S6 | 反向检查是否有参数化、白名单、ORM 自动转义或不可达条件 |
| S7 | 合并不同 chunk 对同一个 `raw_query` 根因的重复报告 |
| S8 | 结合公网暴露和数据库资产提高优先级，并分析能否接入其他攻击链 |
| S9 | 生成人读 Markdown 和平台可读 SARIF |
| S10 | 将字符串拼接改为参数化查询，保存 diff 与 DTO |
| S11 | 检查是否修到根因、其他类似查询是否遗漏、补丁是否引入新风险 |

这个例子揭示了项目的核心思路：**同一条漏洞证据会在多个阶段被逐步增强，而不是让一个模型一次性完成所有判断。**

---

## 20. 各阶段技术总表

| 阶段 | 核心问题 | 主要技术 | 主要产物 | 失败时的典型行为 |
|---|---|---|---|---|
| Auto-Step1 | 哪些文件大概率是噪声？ | 代理调查、排除 overlay | 扫描范围规则 | 可关闭或改用显式 overlay |
| S0 | 外部数据可能流向哪些危险操作？ | Tree-sitter AST、调用图、规则/LLM 标注、污点路径 | `SeedPackage` | 可为空种子继续 |
| S1 | 仓库真实结构是什么？ | 确定性遍历、配置去重、只读代理、路径校验 | `ContextPackage` | 用确定性清单降级 |
| S2 | 攻击者、资产和边界是什么？ | 证据受限威胁建模、OWASP/CWE 基线 | `ThreatModel` | 警告后继续 |
| S3 | 如何把仓库拆成可审计任务？ | 风险分块、污点块、专家块、catch-all | `TaskManifest` | 确定性覆盖继续 |
| S4 | 哪些代码可能有漏洞？ | 上下文切片、并发代理、可选多轮投票 | 候选 `Finding` | 单块失败隔离 |
| S5 | 哪些候选明显不值得验证？ | 规则门槛、AST 回填、便宜去重 | 精简 findings | 记录丢弃原因 |
| S6 | 候选是否经得住反方审查？ | 每 finding 只读代理、严格 verdict、CVSS | 验证 findings | 解析错误记 `VERIFY_ERROR` |
| S7 | 哪些报告其实是同一根因？ | 行号/CWE 规则、语义去重 | 规范 findings | 保留确定性结果 |
| S8 | 风险顺序和组合攻击是什么？ | 环境丰富化、攻击链合成、结果回映射 | `FinalReport` | 生成未排序报告 |
| S9 | 如何接入标准安全平台？ | Markdown 解析、SARIF 2.1.0、CWE taxonomy | `.md`、`.sarif` | 报告健康信息记录错误 |
| S10 | 如何形成最小安全补丁？ | 修复 playbook、写文件代理、策略前后门、DTO | 代码修改、diff、DTO | 按 finding 隔离 |
| S11 | 补丁是否真正有效？ | 多角色只读审查、四 gate 确定性评分 | 验证结果、DTO 回写 | 明确失败/待复核状态 |

---

## 21. 初学者推荐的源码阅读顺序

不要一开始就钻进几千行的 AST 解析器。建议按“主干 → 数据 → 阶段 → 基础设施”的顺序：

1. 先读 `vvaharness/orchestrator/scan.py:81`，只关注各阶段调用顺序和变量如何传递；
2. 读 `vvaharness/models.py` 中五个核心对象：`ThreatModel`、`ContextPackage`、`TaskManifest`、`Finding`、`FinalReport`；
3. 依次读每个阶段的 `run(...)`，暂时跳过辅助函数；
4. 回头细读 S3 的 coverage fallback，因为它最能体现“LLM + 确定性规则”的设计；
5. 细读 S5/S6/S7，理解误报是如何逐层压低的；
6. 再进入 S0 的 `_scan.py`、`_graph.py`，学习 AST 和污点图；
7. 最后读 S10/S11，因为它们是相对独立、权限风险更高的子系统；
8. 用 `tests/` 中与目标函数同名的测试验证自己的理解。

阅读一个函数时，可以固定问五个问题：

```text
1. 输入对象是谁产生的？
2. 哪些字段被当成事实，哪些是模型推断？
3. 输出怎样被 Pydantic 校验？
4. 模型失败、超时或返回坏 JSON 时会怎样？
5. 这一阶段能读/写哪些文件，有没有权限边界？
```

---

## 22. 项目的主要优点、取舍与局限

### 22.1 主要优点

- **分层降低误报**：S4 发现、S5 规则过滤、S6 反方验证、S7 去重，各自职责清晰；
- **覆盖兜底**：S3 不把覆盖率完全交给模型，使用 taint 和 catch-all；
- **结构化交接**：关键数据由 Pydantic 模型约束；
- **可降级**：多个模型阶段失败时尽量保留已有确定性结果；
- **权限意识较强**：检测与验证默认只读，S10 写权限受目录和策略约束；
- **结果可集成**：同时面向人类提供 Markdown，面向平台提供 SARIF；
- **从发现到闭环**：S10/S11 把检测、修复、复核连成完整链路。

### 22.2 重要取舍

- 大模型提升跨文件语义和业务逻辑理解，但带来成本、非确定性和格式失败；
- 静态图提升可解释证据，但动态语言、反射和运行期配置会造成漏边；
- 并行 chunk 提升速度，但相同代码可能在专家块、风险块和 catch-all 中重复审计，因此需要 S7；
- S9 复用 Markdown 作为中间格式，保持两种报告一致，但增加格式耦合；
- S10 自动改代码提高闭环效率，也显著提高操作风险，所以默认扫描行为必须被使用者明确理解。

### 22.3 不应过度承诺的地方

- 不能保证发现所有漏洞；
- 不能把所有静态路径都当成运行时可利用路径；
- 不能把模型置信度当成统计学概率；
- S11 不执行编译和测试；
- 自动补丁必须经过人工审查、测试和正常发布流程；
- 最终 finding 应表述为“候选漏洞/待研判发现”，而不是未经验证的确定事实。

---

## 23. 配置阅读提示

当前默认 profile 位于 `vvaharness/config/profiles/default.yaml`。最值得先看的位置：

| 配置区域 | 大致位置 | 影响 |
|---|---|---|
| `models` | `:36` | 每个角色使用什么模型和后端 |
| `step0` | `:118` | S0 是否开启、规则/LLM、置信度和失败模式 |
| `step1` | `:138` | 自动排除、文件遍历、工具权限和 gap-fill |
| `step2` | `:230` | 威胁模型基线和证据预算 |
| `step3` | `:243` | taint/catch-all/专家任务及切块预算 |
| `step4` | `:271` | 并行数、多轮投票和上下文切片 |
| `step5_prefilter` | `:284` 附近 | 预置信度与证据门槛 |
| `step6_verify` | `:291` 附近 | 验证并行度和最低置信度 |
| `step7_dedup` | `:302` 附近 | 行号容差和语义去重 |
| `step8` | `:308` | 攻击链输出预算与超时 |
| `step_remediate` | `:312` | S10 开关、top-N、写工具和策略门 |
| `step_validate` | `:338` | S11 开关、top-N 和只读工具 |

请注意：本仓库的操作规范要求使用已发布 profile，不要为了让扫描运行而修改 `vvaharness/` 产品源码，也不要临时手写配置绕过错误。运行失败应先执行 `vvaharness doctor` 或 `vvaharness setup` 检查环境。

---

## 24. 最后总结

理解 vvaharness 最好的方式，是把它看成三套能力的组合：

1. **确定性代码分析**负责提供真实文件、AST、调用关系、污点路径、阈值和标准分数；
2. **大模型代理**负责理解业务语义、提出威胁、审计跨文件逻辑、挑战发现、生成修复和进行多角色复核；
3. **工程护栏**负责结构校验、权限限制、脱敏、checkpoint、失败降级和标准化输出。

它的关键价值不在于“用了大模型”，而在于把不同强项安排到合适阶段：机器规则负责可重复的事实判断，模型负责难以编码的语义推理，再用规则和另一组模型对结果进行约束与复核。

当你沿着 `scan_repo(...)` 观察 `SeedPackage → ContextPackage → ThreatModel/TaskManifest → Finding → FinalReport → remediation DTO → validation result` 的变化时，整个项目的核心架构就已经串起来了。
