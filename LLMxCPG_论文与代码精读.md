# LLMxCPG 论文与开源代码精读

> 论文：Ahmed Lekssays et al., *LLMxCPG: Context-Aware Vulnerability Detection Through Code Property Graph-Guided Large Language Models*, USENIX Security 2025, pp. 489–507。  
> 代码：QCRI/llmxcpg，本文核对主分支提交 `fd7af0df8d2221ec196b85bc460da5cb40f6866c`（2026-03-26）。  
> 结论基于论文正文、Artifact Appendix、官方 GitHub、Hugging Face 模型与公开数据文件。

## 1. 先给结论

LLMxCPG 最有价值的不是它训练出的二分类模型，而是这个架构思想：**把 CPG 当作 LLM 的上下文编译器**。先由程序分析把大段代码压缩成安全相关的执行路径和依赖，再让 LLM 判断，明显优于把整个函数、文件或仓库直接塞进上下文。

但它目前不适合作为可直接落地的 PR 安全审查器：

- 论文描述的是“LLM 生成执行路径查询 → 找 interacters → PDG backward slice → LLM 分类”；公开代码实际主要实现了“LLM 生成 source-to-sink 查询 → 提取路径 → 补齐路径所在代码块的首尾行”。论文 Listing 2/3 的关键切片逻辑没有完整落到仓库中。
- 公开推理脚本消费的是已经切好的 benchmark JSON，不会从任意仓库、任意 git diff 自动生成告警。
- 完整训练数据生成过程未公开；作者公开说明只提供提示词和生成后的查询，不计划发布 Figure 5 的数据生成代码。
- 仓库存在多处可复现性和接口问题，包括空的 `pipeline.sh`、查询脚本只处理前 50 条、两阶段 JSON 接口不兼容、训练标签转换错误、Python/依赖/Joern 版本不一致等。
- 论文的“project-level”是多函数/多文件的提交样本分类，并不是对整个仓库做候选点枚举、逐告警定位和覆盖率验证。

因此，我对它的定位是：**一篇很好的研究型架构论文 + 一套可供参考的实验组件，不是一套完整工程实现。**

## 2. 论文的方法到底是什么

整体流程可以压缩成一行：

`代码 → LLMxCPG-Q → CPGQL → Joern/CPG → 安全相关 slice → LLMxCPG-D → Vulnerable/Safe`

### 2.1 LLMxCPG-Q：让 LLM 生成 Joern 查询

论文认为固定 SAST 规则容易漏掉自定义 wrapper、项目特有 API 和非典型 source/sink，因此不完全依赖预定义敏感函数表，而是让一个代码模型针对每个样本生成 CPGQL：

1. 找 source；
2. 找 sink；
3. 用 `reachableByFlows` 找 source-to-sink 执行路径；
4. 可选地排除包含 sanitizer 的路径。

LLMxCPG-Q 由 `Qwen2.5-Coder-32B-Instruct` 微调而来。它在推理时只接收代码，不接收 CWE、漏洞位置或真实标签。

查询监督数据则带有“特权信息”：DeepSeek-v3 在生成训练查询时会看到代码、CWE、漏洞行/函数和漏洞描述；生成结果交给 Joern 执行，失败后把错误返回给 DeepSeek，最多三次，只有有效查询才用于微调 LLMxCPG-Q。这是一种合理的 teacher–student 蒸馏，但 Figure 5 的完整数据生成程序没有公开。

### 2.2 论文声称的三步 slice

论文 Section 3.2 把切片分为三步：

1. **Taint path extraction**：执行 LLMxCPG-Q 生成的 CPGQL，获得潜在漏洞执行路径。
2. **Interacters**：找出与路径节点处于同一源代码行的 identifier，补回仅靠路径无法看到的常量、变量定义等上下文。
3. **Backward slice**：对“路径 + interacters”执行 `reachableByFlows(cpg.all)`，借助 Joern PDG 找到所有能影响这些节点的代码元素。

这个设计的关键不只是删掉无关行，而是把切片准则从“某个已知敏感调用”提升为“模型提出的潜在漏洞执行路径”。这是论文最有新意的地方。

### 2.3 LLMxCPG-D：对 slice 做二分类

第二个模型由 `QwQ-32B-Preview` 微调而来。为了避免完整文本生成，论文只保留 `Yes` 和 `No` 两个 token 对应的语言模型 head 权重，对最后一个位置的两个 logit 做 softmax：

- `p(Yes)`：漏洞概率；
- `p(No)`：安全概率；
- 若 `p(Yes) > γ`，判为 vulnerable。

阈值不是统一的：论文用目标域约 20 个有标签样本校准，报告的阈值为 PrimeVul 0.594、FormAI 0.547、SVEN 0.334、ReposVul 0.193。这一点对实际部署非常重要：论文结果包含目标域阈值校准收益，不能把模型权重视为开箱即用的统一分类器。

## 3. 实验结果应该怎么读

### 3.1 最有说服力的结果

| 结果 | 论文数字 | 我的解读 |
|---|---:|---|
| FormAI 代码缩减 | 78.70% | 合成 C 程序上可显著降噪 |
| PrimeVul 代码缩减 | 67.84% | 真实函数级数据上仍有效 |
| SVEN 代码缩减 | 70.22% | 未见函数级数据也能缩减 |
| ReposVul 代码缩减 | 90.93% | 大文件/多函数场景中价值最大 |
| FormAI Accuracy / F1 | 0.8146 / 0.8075 | 训练域内最好 |
| PrimeVul Accuracy / F1 | 0.7250 / 0.6206 | Precision 1.0、Recall 0.45，偏保守 |
| SVEN Accuracy / F1 | 0.6020 / 0.7048 | 超过论文中的旧基线，但 Accuracy 不高 |
| ReposVul Accuracy / F1 | 0.634 / 0.610 | 可作为研究信号，不够支撑 merge gate |
| PKCO-25 Accuracy / F1 | 0.600 / 0.617 | 有助于降低“纯记忆 CVE”的解释 |

切片消融很有价值：不使用 CPG slice 时，Accuracy 从 0.8146 降至 0.6762（FormAI）、0.7250 降至 0.4875（PrimeVul）、0.6020 降至 0.5078（SVEN）。这说明“先缩小证据上下文”确实是主要贡献，而不是只有更大的模型带来收益。

### 3.2 需要降温理解的结论

1. **查询有效不等于语义正确。** Table 2 的 1278/1278 是 CPGQL 可执行率。50 条人工审计中，正确分类样本只有 76% 的查询与目标漏洞语义一致；在错误分类样本中，40% 查询了错误 CWE，32% 虽然 CWE 对但缺关键上下文。
2. **project-level 不是完整仓库扫描。** ReposVul 只有 120 个平衡样本、来自 53 个项目；每个文件平均 659 LOC、9.28 个函数。模型接收的是预先切好的多函数片段，而不是对仓库所有入口和 sink 做覆盖式枚举。
3. **鲁棒性实验没有覆盖完整前半段。** 论文写的是对“每个 code slice”应用重命名、插入死代码、函数提取、删注释，再评估。因此它主要测试 LLMxCPG-D 对切片变形的鲁棒性，不能证明 LLMxCPG-Q 在原始代码重命名后仍会生成等价查询。
4. **目标域阈值是隐含监督。** 新项目至少需要少量人工标注来校准；若没有这 20 个样本，论文数字未必成立。
5. **基线并不覆盖现代生产 SAST。** 主要对比 VulSim、VulBERTa、ReGVD 等学习模型；Joern-scan 只在 50 个样本的小实验中出现，未系统对比 CodeQL、Semgrep Pro、商业跨文件分析或它们与 LLM 的组合。
6. **漏洞类型集中。** 主要覆盖 C/C++ 内存安全 CWE：119/120/121/122/125/190/415/416/787；论文明确承认竞态、设计缺陷和依赖运行时语义的问题不适合当前静态 CPG 表达。

## 4. 开源代码的真实结构

| 目录/文件 | 实际作用 |
|---|---|
| `queries/generate_and_run_queries.py` | 调 LLM 生成查询并交给 Joern，输出路径 |
| `queries/construct_slice.py` | 重跑查询、抽路径、补代码块边界、保存增强片段 |
| `queries/Components/joern_manager.py` | 通过 CPGQL server client 加载项目、执行查询、解析路径 |
| `queries/Components/c_parser.py` | 正则和大括号驱动的 C 代码块分析器 |
| `queries/Components/enhancer.py` | 把路径行及其所属 block 首尾行加入上下文 |
| `training/llmxcpg_query_finetune.py` | 用 Unsloth/TRL 对查询生成模型做 LoRA SFT |
| `training/llmxcpg_detect_finetune.py` | 用 Unsloth/TRL 对二分类模型做 LoRA SFT |
| `inference/detect_inference.py` | 在五个预切片测试 JSON 上计算 Yes/No 概率和指标 |
| `data/*.json` | 查询训练数据、检测训练数据、已切片测试集 |
| `pipeline.sh` | 当前为空，不存在一键流水线 |

## 5. 论文与代码逐项对齐

| 论文描述 | 公开代码现状 | 影响 |
|---|---|---|
| DeepSeek 生成查询，Joern 报错后最多重试两次 | `generate_and_run_queries.py` 只调用一次 LLM；没有错误反馈重试循环 | 无法复现 Figure 5 的数据生成与纠错过程 |
| Listing 2：查找 interacters | 仓库中没有该查询；作者在 Issue #17 明确说当前代码未包含 | slice 可能缺少关键变量定义 |
| Listing 3：对 path + interacters 做 PDG backward slice | 当前代码只执行模型原始 source-to-sink 查询；没有构造 `execution_path_and_interacters.reachableByFlows(cpg.all)` | 论文最关键的 backward slice 没有完整实现 |
| 最终补充必要上下文 | `enhancer.py` 只加入路径行以及所属 function/if/loop block 的首尾行 | 这是结构补全，不等于 PDG 依赖切片 |
| 两阶段自动流水线 | 第一阶段输出 `llm_queries` 且原样本放在 `details`；第二阶段直接读取顶层 `queries` 和 `code` | 两个脚本不能按 README 所说直接串联，需要转换适配器 |
| 处理整个输入数据集 | 查询脚本硬编码 `dataset = dataset[:50]` | 无提示地只处理前 50 条 |
| 无 flow 时仍应形成可审计结论 | slice 脚本直接 `return`，不生成结果 | 会形成覆盖空洞；端到端 recall 无法仅靠 D 的指标衡量 |
| Python 3.8+ | 使用 `Dict | None`，且 `Components/slice.py` 的嵌套引号 f-string 需 Python 3.12 才能解析 | 文档中的 Python 3.8/3.11 环境不能稳定运行切片脚本 |
| Joern 测试版本 4.0.408 | Dockerfile 下载 `latest` | 查询 API 漂移会破坏复现 |
| 论文：LLaMA-Factory，LoRA r=8/alpha=4/lr=1e-4 | 代码用 Unsloth/TRL；脚本默认值不同；发布的 D adapter 实际为 r=64/alpha=32、rsLoRA | 论文配置不能由公开脚本直接复现 |
| 公共检测训练集可用于训练脚本 | 公共 `llmxcpg_detect_train.json` 标签是 Yes/No；训练脚本却只在值等于 `VULNERABLE` 时映射为 Yes | 直接运行会把公开训练集全部映射成 No |
| ReposVul 阈值 0.193 | 当前推理代码默认 0.307 | 与论文不一致；Issue #23 报告按公开脚本只能得到 0.5 Accuracy |

还有几个数据口径差异：

- 论文 Table 1 的训练源样本共 12,944 条，而公开 `llmxcpg_detect_train.json` 只有 2,389 条；仓库未说明从源池到最终 slice 训练集的覆盖率和丢弃原因。
- 论文 Table 1 写 SVEN 259/259，公开 `sven_test.json` 只有 254 条（129 vulnerable、125 benign）。
- 论文 PKCO-25 是 114 条，当前公开文件是 138 条，应该是论文后更新的数据版本。

这些差异不必然推翻论文结果，但意味着当前公开推理脚本评估的是 **LLMxCPG-D 在成功生成的预切片上的表现**，不能直接当作完整系统从原始代码开始的端到端效果。

## 6. 对你要做的 git diff + SAST 方案，应该拿走什么

### 值得直接吸收

1. **CPG/静态分析负责证据检索，LLM 负责判定和解释。** 不让 LLM 自己在仓库里“自由找上下文”。
2. **以执行路径为 slice criterion。** 比单纯扩展 changed function、调用者/被调用者更聚焦。
3. **将 source、sink、sanitizer、控制依赖和跨函数调用链显式提供给模型。** 这会显著降低纯代码 prompt 的歧义。
4. **把查询和 slice 保存为可审计中间产物。** 用户应能看到“为什么这些代码被送给模型”。
5. **分类与解释分离。** 先用稳定的分数/规则决定是否告警，再单独生成自然语言审查意见，避免解释文本影响门禁判定。

### 不建议照搬

1. 不要让 LLM 直接生成任意 Scala/CPGQL 后在高权限 Joern 控制台执行。应采用受限 DSL、查询模板或 AST allowlist，并在无网络、只读容器内运行。
2. 不要把 LLMxCPG-D 的 benchmark 阈值直接用作 merge gate。应在你的仓库和漏洞类型上校准，并保留“未知/证据不足”状态。
3. 不要只评估成功切出的样本。query error、empty flow、超时、解析失败都必须计入端到端 FN 和 coverage。
4. 不要让模型先猜 CWE 再决定是否分析。git diff 中应由 changed line、SAST finding、危险 API、入口点等确定性信号提供候选种子。
5. 不要每个样本重建/重启 Joern。PR 场景应缓存基线 CPG，按 commit 或模块增量更新，至少做到仓库级复用。

## 7. 推荐的落地架构

建议把 LLMxCPG 改造成下面的“diff-first、SAST-seeded、coverage-aware”流程：

1. **Diff 解析**：把 changed hunks 映射到函数、类、配置项和调用边。
2. **候选生成**：运行 Semgrep/CodeQL/Joern 固定规则；同时识别危险 API、鉴权边界、反序列化、命令执行、SQL、路径和内存操作。
3. **CPG 证据切片**：以“changed line + SAST source/sink”为共同种子，做确定性的 backward data slice、control dependencies、有限深度 caller/callee expansion，并保留必要声明、宏和类型。
4. **LLM 查询增强**：只在固定查询无结果或项目 wrapper 未识别时，让 LLM 选择/填充受限查询模板，而不是生成任意 CPGQL。
5. **LLM 判定**：输入 diff、切片、SAST finding、source/sink/sanitizer 路径和相关测试；输出结构化风险、置信度、证据行、攻击前提和建议修复。
6. **确定性后处理**：只有能映射到新增/修改行，且证据闭环的 finding 才进入 PR 评论；旧问题单独归档。
7. **覆盖率台账**：每个 changed hunk 必须属于 `已分析 / 无候选 / 分析失败 / 超预算 / 不支持语言` 之一，禁止静默丢样本。
8. **评估**：同时报告 end-to-end recall、误报/千行、query/slice coverage、平均延迟、token、人工接受率，以及对 rename/dead-code/function-extraction 的完整流水线鲁棒性。

如果按研发优先级排：

- **P0**：先做 deterministic CPG slice + diff 归因 + 覆盖率，不训练模型。
- **P1**：用通用代码 LLM 做结构化判定和解释，建立真实 PR 反馈集。
- **P2**：再评估是否需要类似 LLMxCPG-Q 的专用查询模型；多数团队早期用模板选择/RAG 就够了。
- **P3**：数据积累后才微调 detection model，并用跨项目、跨时间、完整流水线的测试集验证。

## 8. 最终评价

| 维度 | 评价 |
|---|---|
| 研究创意 | 很强；CPG-guided context construction 是正确方向 |
| 论文实验 | 有价值，但 project-level、鲁棒性和端到端覆盖需要谨慎解读 |
| 模型开放 | Q/D 模型与部分数据已开放，优于只发论文 |
| 方法复现 | 中低；关键训练数据生成、interacters/backward slice 和精确训练配置不完整 |
| 工程可用性 | 低；不是一键流水线，也没有 git diff、SARIF、CI、缓存和告警生命周期 |
| 对你的项目价值 | 高；适合做架构参考和研究基线，不适合直接 fork 后投入生产 |

## 9. 一手资料

- [USENIX 官方论文页面](https://www.usenix.org/conference/usenixsecurity25/presentation/lekssays)
- [官方 GitHub 仓库](https://github.com/qcri/llmxcpg)
- [Zenodo 论文期代码快照（版本 d49afdd）](https://zenodo.org/records/15614095)
- [官方 Hugging Face 模型集合](https://huggingface.co/collections/QCRI/llmxcpg)
- [Issue #6：作者说明不发布 Figure 5 查询训练数据生成代码](https://github.com/qcri/llmxcpg/issues/6)
- [Issue #17：作者确认 Listing 2 当前未包含在代码中](https://github.com/qcri/llmxcpg/issues/17)
- [Issue #23：公开推理脚本无法复现 ReposVul 结果](https://github.com/qcri/llmxcpg/issues/23)

