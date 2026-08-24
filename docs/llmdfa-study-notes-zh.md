# LLMDFA 精读：用 LLM、Tree-sitter 与 SMT 做免编译数据流分析

> 阅读对象：Chengpeng Wang 等，*LLMDFA: Analyzing Dataflow in Code with Large Language Models*，NeurIPS 2024。<br>
> 文档定位：中文学习笔记 + 方法复盘 + 实验审读 + 官方代码核查 + 对 `vvaharness` 的落地启示。<br>
> 阅读版本：以 NeurIPS 2024 会议版为主，辅以 arXiv v2 和官方仓库；代码核查基于官方仓库提交 `fca638790cc0a5cc49afd9d6bc31d1f04efc4af5`。<br>
> 最后核对：2026-08-24。

## 0. 先给结论

LLMDFA 的真正贡献并不是“让 LLM 直接扫描代码”，而是提出了一种更可信的神经符号式分工：

1. 让 LLM **合成工具**，而不是直接给出所有判断；
2. 让确定性的 Tree-sitter 负责抽取 source/sink 和分支信息；
3. 只把较小的、函数内的数据流摘要问题交给 LLM；
4. 将函数摘要通过上下文敏感的跨过程搜索拼成 source-to-sink 候选路径；
5. 让 LLM 生成 Z3 脚本，再由 SMT 求解器判断路径约束是否可满足。

可以把它浓缩为下面这个判定式：

```text
漏洞候选 = source/sink 定位正确
         ∧ source 能沿函数摘要传播到 sink
         ∧ 对应路径条件可满足
```

最值得学习的是它的系统设计原则：**把开放式语义理解拆成局部任务，并尽量要求模型产出可执行、可检查的中间物。**

但 LLMDFA 不是一个具有健全性保证的静态分析器。它的核心函数摘要仍由 LLM 判断；Z3 只能验证“被正确编码出来的约束”，无法修复漏掉的数据流或错误的约束翻译；求解脚本多次失败后还会退回到纯 LLM 判断。因此，LLMDFA 应被理解为高质量的漏洞发现/分诊方法，而不是形式化证明系统。

## 1. 论文试图解决什么问题

### 1.1 传统数据流分析的两个使用门槛

论文重点讨论两个痛点：

- **编译依赖**：许多分析器依赖编译器前端产生的 IR；不完整代码、依赖缺失、构建系统老化都可能让分析无法启动。
- **定制成本**：不同漏洞类型需要不同的 source、sink、传播规则和精度设置，通常需要程序分析专家编写规则或修改分析器。

LLMDFA 的目标是：给定源代码、控制流信息和用户定义的 source/sink 语义，在不要求成功编译的情况下，自动回答路径敏感的 source-to-sink 数据流问题。

这里的“免编译”需要准确理解：

- 它不要求编译为 LLVM IR、Soot IR 等中间表示；
- 它仍然依赖 Tree-sitter 解析源代码，并需要构造函数、调用关系、分支范围等结构信息；
- 因而它是 **compilation-free**，并不是 **program-structure-free**。

### 1.2 为什么不能直接问 LLM“这里有没有漏洞”

论文把端到端分析的主要失败归纳为三类：

1. source/sink 识别错误，导致后续分析从错误的起点出发；
2. 大程序超出上下文窗口，函数内的小错误在跨过程拼接时累积放大；
3. LLM 不擅长可靠判断复杂逻辑约束的可满足性，容易把不可执行路径当成漏洞路径。

LLMDFA 的三阶段架构正好逐一对应这三种失败。

## 2. 必要的形式化背景

### 2.1 控制流图

论文将程序 `P` 的控制流图定义为带标签有向图：

```text
G := (S, E_l)
```

- `S` 是程序语句集合；
- `E_l(s, s')` 表示从语句 `s` 紧接着执行到 `s'` 所需满足的布尔条件。

边上的条件标签使控制流图不仅表达“能走到哪里”，还表达“在什么条件下能走到那里”。

### 2.2 数据流事实

如果第 `m` 行变量 `a` 的值可能影响第 `n` 行变量 `b` 的值，论文记作：

```text
a@l_m  ->  b@l_n
```

“影响”的具体含义随任务变化：

- 对 XSS/命令注入，通常关心依赖或污点传播；
- 对除零错误，要求更强的“值相等”传播，因为需要证明除数可以保持为零。

所以 LLMDFA 并不是只有一套固定 taint 语义，它还需要任务特定的传播规则。

### 2.3 路径条件

对路径 `p = s_i1, s_i2, ..., s_in`，其路径条件是沿途控制流边条件的合取：

```text
psi(p) = AND E_l(s_ij, s_i(j+1))
```

如果 `psi(p)` 不可满足，则图上看似存在的数据流不会对应任何具体执行。路径不敏感分析若不剪掉它，就会产生误报。

### 2.4 论文最终求解的问题

给定：

- 程序源代码 `P`；
- 控制流图 `G`；
- 用户指定的 source 集合 `V_src`；
- 用户指定的 sink 集合 `V_sink`；

LLMDFA 要找出所有从 `V_src` 到 `V_sink` 的数据流事实，并验证诱导这些事实的路径是否可行。

## 3. 总体架构

```mermaid
flowchart LR
    A["源代码 + 控制流/调用信息"]
    B["source/sink 自然语言规格 + 示例"]
    C["阶段 I：LLM 合成 Tree-sitter 抽取器"]
    D["确定性的 source/sink 位置"]
    E["阶段 II：函数级 few-shot CoT 摘要"]
    F["函数内 summary edges"]
    G["上下文敏感的跨过程拼接"]
    H["source-to-sink 候选路径"]
    I["解析器抽取分支与路径信息"]
    J["阶段 III：LLM 合成 Z3 Python 脚本"]
    K["执行、报错反馈、最多若干次修复"]
    L{"SAT?"}
    M["报告候选漏洞"]
    N["剪掉不可行路径"]
    O["脚本仍失败时退回 LLM 判断"]

    A --> C
    B --> C
    C --> D
    D --> E
    A --> E
    E --> F
    F --> G
    G --> H
    H --> I
    I --> J
    J --> K
    K --> L
    L -->|是| M
    L -->|否| N
    K -->|无法得到 SAT/UNSAT| O
    O --> M
```

各组件的信任边界如下：

| 任务 | 主要执行者 | 产物 | 是否确定性 | 主要剩余风险 |
|---|---|---|---|---|
| source/sink 定位 | LLM 合成代码 + Tree-sitter 执行 | AST 抽取器及位置 | 抽取器固定后确定 | 合成器可能只拟合示例，漏掉未见语法形态 |
| 函数内数据流 | LLM few-shot CoT | `(start, end)` 摘要边 | 否 | 漏传播、伪传播、长函数与指针语义错误 |
| 跨过程拼接 | 传统搜索算法 | source-to-sink trace | 给定摘要后确定 | 错误摘要会被系统化传播 |
| 分支信息抽取 | Tree-sitter | 条件、true/else/case 范围 | 基本确定 | 不完整 CFG、全局状态、动态调用 |
| 路径可行性 | LLM 合成约束 + Z3 | SAT/UNSAT | Z3 求解确定，编码不确定 | 约束语义翻译错误；失败后退回 LLM |

## 4. 阶段 I：source/sink 抽取器合成

### 4.1 输入与输出

输入包括：

- source/sink 的自然语言规格 `S`；
- 带标注的示例程序 `E_spec`；
- 示例对应的 Tree-sitter AST；
- 人工提供的 AST 遍历骨架。

LLM 需要填充骨架，生成 Python 抽取器。系统随后在示例上执行该抽取器，比较其输出与标注：

- 有漏报时，把遗漏位置反馈给 LLM；
- 有误报时，把错误位置反馈给 LLM；
- 有执行错误时，把错误信息反馈给 LLM；
- 继续修复，直到示例上的 source/sink 全部正确。

### 4.2 为什么比直接问 LLM 更可靠

直接逐行问模型既贵又不稳定。合成抽取器后：

- 对每个待分析函数只需执行本地 AST 遍历；
- 同一输入会得到同一结果；
- source/sink 的判定可以回溯到具体 AST 节点与脚本分支；
- 某一漏洞类型的抽取器是一次性成本，可跨函数和样本复用。

这个设计的本质是把自然语言规格编译成一个小型、可执行的静态分析规则。

### 4.3 不应忽略的人工工作

“可定制”并不等于“零人工”：

- 作者根据 Juliet 注释人工枚举了 source/sink 的不同形态；
- few-shot 示例及预期位置需要人工给出；
- 不同漏洞类型还要提供相应的数据流传播规格；
- 抽取器只在示例上通过，不代表对所有未见 AST 形态都正确。

论文中三类 Java 漏洞的抽取阶段达到 100% precision/recall，说明这一策略在其基准上有效；但它更像“自动合成领域规则”，而不是无需领域定义的通用漏洞发现。

### 4.4 附录中的合成稳定性

作者把每类抽取器重复合成 20 次。多数抽取器无需修复即可成功，但也存在明显难例：使用 Claude-3 合成 XSS sink 抽取器时，首次成功比例为 0%，平均需要 7.20 次修复，最大达到 30 次。这说明“一次性合成”可以摊销运行成本，却不等于合成过程总是很轻。

## 5. 阶段 II：函数内数据流摘要

### 5.1 为什么先做函数摘要

直接把全程序塞进上下文会带来长度、成本和错误累积问题。LLMDFA 将跨过程事实拆成多个函数内事实，再拼接：

```text
函数内摘要 + 调用/返回连接 + 字段连接 = 跨过程 source-to-sink 路径
```

对于函数 `f`，论文查询的摘要边是：

```text
起点：V_src^f ∪ V_par^f ∪ V_out^f
终点：V_sink^f ∪ V_arg^f ∪ V_ret^f
```

其中：

- `V_par`：函数形参；
- `V_ret`：函数返回值；
- `V_arg`：调用其他函数时传入的实参；
- `V_out`：被调用函数返回后，在当前函数中接收结果的变量。

官方实现还把字段读取加入摘要起点、字段写入加入摘要终点。

### 5.2 LLM 实际回答的问题

对每个候选 `(start, end)` 对，模型看到：

- 一个函数的带行号代码；
- 一组短小的典型传播示例；
- 直接使用、赋值、覆盖、load/store 等分析规则；
- 一个具体的 Yes/No 数据流问题；
- “逐步分析并解释”的输出要求。

模型不是一次生成整张数据流图，而是判定一个起点能否影响一个终点。官方实现会遍历起点与终点的笛卡尔积，并缓存已判定的 reachable/unreachable 摘要。

### 5.3 few-shot CoT 在这里解决了什么

few-shot 示例把常见语义模式显式展示给模型，例如：

- 同一变量在中间未被覆盖；
- `b = a` 产生从 `a` 到 `b` 的传播；
- 中间变量形成传递链；
- source 与 sink 位于互斥分支时不可达。

它的作用不是提供形式化保证，而是把模型的注意力收敛到局部程序语义，减少无依据的跳步。

### 5.4 跨过程拼接与上下文敏感性

代码实现使用扩展的 CFL reachability 思路匹配调用和返回：

- 实参摘要边可进入被调函数对应形参；
- 被调函数返回值可回到正确调用者的接收变量；
- 带符号的 context ID 栈检查 call/return 是否匹配；
- 字段读写也用于跨函数传播，但源码直接将这部分标为 `error prone`。

因此，LLMDFA 的上下文敏感性不是 LLM 自己“记住调用栈”，而是传统图搜索在摘要层维护调用/返回可实现性。这正是“LLM 为主、程序分析为辅助”中很有价值的分工。

## 6. 阶段 III：路径可行性验证

### 6.1 基本流程

对每条 source-to-sink 候选路径：

1. Tree-sitter 根据 trace 中的程序位置抽取所属 `if`/`else`/`switch case` 和条件表达式；
2. LLM 根据路径信息与 Python 骨架生成调用 Z3 的脚本；
3. 本地执行脚本并读取 `SAT` 或 `UNSAT`；
4. 若脚本报错，把错误消息反馈给 LLM 继续修复；
5. 论文实验最多修复 3 次；仍无法求解则退回到 LLM 直接判断路径是否可达。

`UNSAT` 用来剪掉不可执行路径；`SAT` 表示当前约束编码下没有发现矛盾。

### 6.2 Z3 能保证什么，不能保证什么

Z3 能可靠回答：**给定的逻辑公式是否可满足。**

它不能自动保证：

- LLM 是否把 Java 表达式正确翻译成 Z3；
- 是否收集到了完整路径条件；
- 用户自定义函数、全局变量和库函数的语义是否建模正确；
- 上一阶段给出的数据流路径是否真实存在。

所以应区分两种正确性：

```text
求解正确性：Z3 对已编码公式的 SAT/UNSAT 判断
编码正确性：已编码公式是否忠实表达原程序路径
```

LLMDFA 强化了前者，但后者仍是主要风险。

### 6.3 官方实现比论文抽象更局部

论文形式化描述的是整条路径条件的合取。代码中，验证器会按 trace 中的局部程序位置收集其所在分支，分别生成/执行求解脚本；任一局部约束为 `UNSAT` 就拒绝路径，全部得到 `SAT` 才接受。若任何脚本始终无法产生 `SAT/UNSAT`，则整个候选回退到 LLM 路径判断。

这是一种实用的“找矛盾即可剪枝”策略，但不应把它等同于构造了完整、跨过程、全状态的符号执行公式。

### 6.4 脚本合成效果

使用 GPT-3.5 时，DBZ/XSS/OSCI 分别有 75.20%/96.43%/85.25% 的求解脚本首次生成即可运行；三轮修复后仍失败并回退 LLM 的比例分别为 0.61%/3.57%/4.92%。

但“脚本能运行”也不代表“约束编码正确”。附录报告三类任务中正确编码路径条件的比例分别为 78.57%/88.68%/76.34%。部分错误编码碰巧保持相同的可满足性，因此最终判定仍可能正确。

## 7. 用一个小例子走完三阶段

下面是为理解方法重新构造的例子，并非论文代码原文：

```java
int forward(int p) {
    return p;
}

void demo(String raw) {
    int x = Integer.parseInt(raw); // source：x 可能为 0
    int guarded = x * x + 1;
    print(100 / guarded);          // sink A：安全，guarded 恒不为 0

    int y = forward(x);
    if (Math.abs(y) > 1) {
        print(100 / y);            // sink B：x=0 时分支不可达
    }

    print(100 / y);                // sink C：真实 DBZ 候选
}
```

LLMDFA 的推理链如下：

1. 阶段 I 用合成抽取器找出 `x` 为 source，三个除数为 sinks；
2. 阶段 II 产生 `x -> forward(p) -> return -> y` 的函数内摘要并跨过程拼接；
3. sink A 因 `guarded = x*x+1` 不保持“与零相等”的传播而不形成 DBZ 路径；
4. sink B 虽然存在 `x -> y` 数据流，但把 `x=0` 与 `abs(y)>1` 编入约束后得到 `UNSAT`；
5. sink C 的路径没有阻止 `y=0` 的条件，因此可被报告为候选。

这也说明路径敏感验证是最后的“减误报”环节，而不是数据流摘要的替代品。

## 8. 实验设计

### 8.1 模型与设置

会议版评估四个模型：

- `gpt-3.5-turbo-0125`
- `gpt-4-turbo-preview`
- `gemini-1.0-pro`
- `claude-3-opus`

温度设置为 0。作者同时指出，即使贪心解码，GPU 非确定性仍会带来随机性。整套实验总花费为 1,622.02 美元。

### 8.2 数据集

| 数据集 | 用途 | 规模/特点 |
|---|---|---|
| Juliet Java | 主实验 | 1,850 个 DBZ、666 个 XSS、444 个 OSCI 标注漏洞；移除注释并重命名函数 |
| TaintBench | 真实 Android 恶意应用 | 39 个应用，约 137.6 万行、15.5 万函数、53 种 source-sink 形式 |
| Juliet C/C++ | 多语言扩展 | DBZ、绝对路径穿越 APT、OSCI |
| SecBench.js | 真实 JavaScript 包 | 138 个已分配 CVE 的漏洞，覆盖命令注入、tainted path、代码注入 |

Juliet 的多个 Java 文件会被拼接成单个文件，即使拼接后无法编译；这正是作者用于展示“免编译”的场景之一。

### 8.3 指标评估范围

总体检测在 Juliet 数据上计算 precision、recall、F1。阶段级评估有所不同：由于人工检查所有路径成本过高，作者为每种漏洞选择 37 个程序，人工核查数据流摘要和值得验证的路径条件。阅读阶段级结果时不能把这 37 个程序误认为完整 Juliet 规模。

TaintBench 也没有全量评估：作者随机选择的 source/sink 对覆盖 ground truth 203 条数据流路径中的 80 条，并只使用 GPT-3.5。

## 9. 主要实验结果

### 9.1 不同模型的端到端检测结果

以下是论文表 1 的 `Detection` 行：

| 漏洞 | 模型 | Precision | Recall | F1 |
|---|---|---:|---:|---:|
| DBZ | GPT-3.5 | 73.75% | 92.16% | 0.82 |
| DBZ | GPT-4 | 81.38% | 95.75% | 0.87 |
| DBZ | Gemini-1.0 | 66.57% | 74.21% | 0.70 |
| DBZ | Claude-3 | 76.91% | 82.67% | 0.80 |
| XSS | GPT-3.5 | 100.00% | 92.31% | 0.96 |
| XSS | GPT-4 | 100.00% | 98.64% | 0.99 |
| XSS | Gemini-1.0 | 100.00% | 94.60% | 0.97 |
| XSS | Claude-3 | 100.00% | 86.49% | 0.93 |
| OSCI | GPT-3.5 | 100.00% | 78.38% | 0.88 |
| OSCI | GPT-4 | 100.00% | 89.19% | 0.94 |
| OSCI | Gemini-1.0 | 100.00% | 94.59% | 0.97 |
| OSCI | Claude-3 | 100.00% | 97.30% | 0.99 |

值得注意的是，模型强弱并非所有任务上单调一致；Gemini 在 DBZ 上明显较弱，却在 OSCI 上表现很好。这表明性能同时受任务语义、prompt 规则和模型行为影响。

### 9.2 GPT-3.5 的阶段级表现

| 漏洞 | 阶段 | Precision | Recall | F1 |
|---|---|---:|---:|---:|
| DBZ | Extract | 100.00% | 100.00% | 1.00 |
| DBZ | Summarize | 90.95% | 97.57% | 0.94 |
| DBZ | Validate | 81.58% | 99.20% | 0.90 |
| DBZ | Detection | 73.75% | 92.16% | 0.82 |
| XSS | Extract | 100.00% | 100.00% | 1.00 |
| XSS | Summarize | 86.52% | 96.25% | 0.91 |
| XSS | Validate | 100.00% | 100.00% | 1.00 |
| XSS | Detection | 100.00% | 92.31% | 0.96 |
| OSCI | Extract | 100.00% | 100.00% | 1.00 |
| OSCI | Summarize | 89.57% | 85.76% | 0.88 |
| OSCI | Validate | 100.00% | 97.14% | 0.99 |
| OSCI | Detection | 100.00% | 78.38% | 0.88 |

阶段指标都较高，但误差会复合：DBZ 的三阶段单项都不算差，最终 precision 仍降到 73.75%。这正是流水线系统需要追踪中间证据和误差来源的原因。

### 9.3 与传统分析器比较

使用 GPT-3.5 的 LLMDFA 与两个工业静态分析器对比如下：

| 漏洞 | 方法 | Precision | Recall | F1 |
|---|---|---:|---:|---:|
| DBZ | LLMDFA | 73.75% | 92.16% | 0.82 |
| DBZ | CodeFuseQuery | 29.41% | 81.08% | 0.43 |
| DBZ | Pinpoint | 93.78% | 63.19% | 0.76 |
| XSS | LLMDFA | 100.00% | 92.31% | 0.96 |
| XSS | CodeFuseQuery | 92.26% | 79.67% | 0.86 |
| XSS | Pinpoint | 100.00% | 47.49% | 0.64 |
| OSCI | LLMDFA | 100.00% | 78.38% | 0.88 |
| OSCI | CodeFuseQuery | 87.46% | 54.05% | 0.67 |
| OSCI | Pinpoint | 100.00% | 31.35% | 0.48 |

论文认为：

- CodeFuseQuery 的 DBZ precision 低，主要因为路径不敏感；
- CodeFuseQuery 对全局变量等复杂结构支持不足，影响 recall；
- Pinpoint precision 高但 source/sink 建模与定制不足，导致 recall 低；
- LLMDFA 相比 CodeFuseQuery 和端到端 few-shot CoT，平均 F1 分别提高 0.23 和 0.36。

比较时仍需谨慎：LLMDFA 的 source/sink 规格和示例是针对任务准备的，而传统分析器的定制程度、规则成熟度会显著影响结果，并非所有现实部署都会复现同样差距。

### 9.4 TaintBench

论文表 3 给出的结果：

| 方法 | Precision | Recall | F1 |
|---|---:|---:|---:|
| LLMDFA + GPT-3.5 | 75.38% | 61.25% | 0.67 |
| 端到端 GPT-3.5 | 43.48% | 25.00% | 0.32 |
| CodeFuseQuery | 72.92% | 43.75% | 0.55 |

真实程序上的主要错误来源变成了数据流摘要：

- 长函数中的复杂 `try-catch + while` 让模型漏掉真实摘要，产生 false negative；
- 长函数中互斥命令分支之间被错误连出数据流，产生 false positive。

这说明函数切分并不能彻底消除上下文长度和控制流复杂度问题。

### 9.5 多语言结果

论文报告把实现迁移到 C/C++ 和 JavaScript 的改动不超过 100 行，主要是 AST node type 和 parser 初始化。

| C/C++ 任务 | Precision | Recall | F1 |
|---|---:|---:|---:|
| DBZ | 85.71% | 83.94% | 84.77% |
| APT | 100.00% | 86.83% | 92.92% |
| OSCI | 97.36% | 73.68% | 83.98% |

| SecBench.js 任务 | Precision | Recall | F1 |
|---|---:|---:|---:|
| Command Injection | 94.44% | 67.33% | 0.79 |
| Tainted Path | 50.00% | 100.00% | 0.67 |
| Code Injection | 90.91% | 83.33% | 0.87 |
| Overall | 92.52% | 71.74% | 0.81 |

不过，当前公开仓库的 `lib/build.py` 只构建 Java grammar，`TSParser` 也固定初始化 Java；论文中的 C/C++/JavaScript 迁移实现没有以通用 CLI 形态出现在该仓库中。因此，“易迁移”有实验支持，但下载仓库后并不能直接切换 `--language` 复现这些表格。

## 10. 消融实验告诉了我们什么

三种消融分别去掉一个关键设计：

| 消融 | 改动 | 观察 | 可以支持的结论 |
|---|---|---|---|
| NoSynExt | 不合成解析器，直接让 LLM 找 source/sink | 三类漏洞都出现更多 source/sink 误报 | 可执行抽取器明显优于逐次自然语言定位 |
| NoCoT | 无 few-shot CoT，直接问函数内数据流 | 难以识别复杂传播，recall 大幅下降 | 规则化示例与局部推理链对摘要很重要 |
| NoSynVal | 不合成 Z3 程序，直接让 LLM 判断路径 | DBZ 有收益；XSS/OSCI 差距不明显 | SMT 对含不可行路径的数据集更有价值 |

最后一项需要特别审慎：Juliet 的 XSS/OSCI 样本没有由不可行路径诱导的对应漏洞候选，因此该数据分布无法充分检验 SMT 阶段的贡献。消融结果证明了 DBZ 场景的价值，不能直接推出所有漏洞类别都能获得同等收益。

## 11. 失败案例与根本局限

### 11.1 函数摘要仍是最大的不确定来源

论文与真实应用实验都表明，长函数、循环、异常处理和复杂指针/字段操作会让摘要器：

- 漏掉真实传播；
- 跨互斥分支产生伪传播；
- 把控制流顺序理解反；
- 在跨函数拼接后放大局部错误。

阶段 I 和 III 引入外部工具后，中间的 LLM 摘要就成为系统精度的主要瓶颈。

### 11.2 库函数语义可能被错误编码

论文给出的典型例子是绝对值条件。正确语义应是两个区间的析取，模型却可能生成互相矛盾的合取。错误公式有时“碰巧”仍得到期望的 UNSAT，但这是结果正确、理由错误，不能视为可靠证明。

### 11.3 用户函数用于条件时建模不足

如果条件依赖用户自定义函数，当前实现不会递归检索其定义并构造语义模型。随机布尔函数可能被错误地直接当成 true 或 false，造成误报或漏报。

### 11.4 全局变量和跨位置更新

实现主要通过简单解析获得字段初始化，难以追踪全局变量在不同函数中的更新。分支条件若依赖可变全局状态，路径可行性会被错误判断。

### 11.5 “路径敏感”不是完整符号执行

LLMDFA 能利用部分分支条件剪枝，但没有完整建模：

- 堆对象与别名；
- 动态分派与反射；
- 环境、并发和回调；
- 未建模库函数；
- 跨函数全局状态；
- 所有路径条件的精确合取。

更准确的表述是：它实现了基于候选 trace 的、工具辅助的路径可行性过滤。

### 11.6 无健全性或完备性保证

- false negative 可能来自 source/sink 漏检、摘要漏检、错误 UNSAT；
- false positive 可能来自伪摘要、漏条件、错误 SAT；
- fallback 到 LLM 会进一步削弱形式化保证；
- 论文自身也明确指出错误条件编码可能破坏 soundness。

### 11.7 成本和规模

论文认为该方法更适合特定模块，而非直接扫描整个大型程序。原因包括：

- 起点与终点笛卡尔积会触发大量 LLM 调用；
- few-shot prompt 较长；
- 每条候选路径可能需要单独合成求解脚本；
- 长函数本身又会降低摘要质量。

可行的扩展方向是切片、缓存、并行化和只对高风险候选调用 LLM/SMT。

## 12. 对实验结论的批判性审读

### 12.1 摘要中的平均值与正文表格不一致

NeurIPS 版摘要与引言声称平均 precision/recall 为 87.10%/80.77%。这两个数可以由 GPT-3.5 的三类 Juliet 结果，加上引言中的 TaintBench 74.63%/60.24% 计算得到：

```text
Precision = (73.75 + 100 + 100 + 74.63) / 4 = 87.095%
Recall    = (92.16 + 92.31 + 78.38 + 60.24) / 4 = 80.7725%
```

但同一会议版的第 4.5 节和表 3 给出的 TaintBench 结果是 75.38%/61.25%。论文没有解释这组差异。学习或引用时建议：

- 引用总览结论时保留摘要的 87.10%/80.77%；
- 引用 TaintBench 细节时明确采用表 3 的 75.38%/61.25%；
- 不要把两组数字混为同一个实验快照。

此外，SecBench.js 正文写 overall precision 92.54%，表 5 写 92.52%；本笔记采用表格值 92.52%。

### 12.2 基准代表性

- Juliet 高度模板化，真实项目的框架回调、依赖、并发和动态特性更复杂；
- 去注释和重命名能降低直接泄漏，但不能消除模型训练数据记忆或模板结构泄漏；
- TaintBench 更真实，却只评估 80/203 条 ground-truth 路径；
- 阶段级人工检查每类只选 37 个程序；
- 没有报告端到端结果的置信区间或多次运行方差。

因此，实验充分说明“这种分解比端到端 prompting 更有潜力”，但不足以证明对任意大型真实仓库都具有稳定精度。

### 12.3 基线公平性

传统分析器的表现高度依赖规则、前端、库模型和任务定制。LLMDFA 获得了任务特定 source/sink 规格、few-shot 示例和传播规则；如果传统基线没有得到对等深度的规则工程，比较会同时测量“方法差异”和“定制投入差异”。

### 12.4 模型与成本已经过时

论文模型是 2024 年早期版本，价格与能力都已变化。论文报告的单类平均成本 DBZ/XSS/OSCI 为 0.14/0.05/0.04 美元，但这些数不应直接用于今天的预算；复现时应记录 token、模型快照、重试率、缓存命中和单位候选路径成本。

## 13. 官方仓库代码核查

### 13.1 代码模块与论文阶段的对应

| 论文概念 | 官方仓库位置 | 作用 |
|---|---|---|
| source/sink extractor synthesis | `src/TSAgent/synthesis/`、`TS_syner.py` | 从规格和示例合成 Tree-sitter 抽取器 |
| 已合成抽取器 | `src/TSAgent/TS_synthesis_extractor.py` | DBZ/XSS/OSCI 的 source/sink 定位 |
| 函数内摘要 | `src/LMAgent/flow/intra_flow_propagator.py` | 对 start/end 对逐个调用 LLM |
| 跨过程搜索 | `src/engine/DFA.py` | 摘要拼接、调用/返回上下文检查、候选 trace |
| 路径验证 | `src/LMAgent/flow/inter_flow_validator.py` | 抽取条件、合成并执行 Z3 脚本、fallback |
| 运行入口 | `src/run_llmdfa.py` | 固定三类 Juliet 任务的批处理 CLI |

### 13.2 研究原型而不是通用扫描 CLI

当前 `run_llmdfa.py` 的 `--bug-type` 只接受 `dbz/xss/osci`，并把它们映射到仓库内置 benchmark 和固定 JSON prompt/spec。没有 `--repo` 或 `--language` 参数。因此：

- 可以较方便地复现内置 Juliet demo/全量实验；
- 不能不改代码就扫描任意 Java 仓库；
- 对新漏洞类型需要准备 source/sink/propagator/validator 规格，并增加运行映射；
- 对新语言需要改 Tree-sitter grammar、AST node type、parser 与前端逻辑。

### 13.3 README 与实际参数不一致

README 示例使用：

```text
-syn-solve
```

实际 `argparse` 注册的是：

```text
-syn-solver
```

复现时应以 `python run_llmdfa.py -h` 和源码为准，使用 `-syn-solver`。否则命令会报未知参数。

### 13.4 公开实现目前主要支持 Java

虽然论文报告了 C/C++/JavaScript 实验，当前仓库的：

- `lib/build.py` 只拉取并构建 `tree-sitter-java`；
- `TSParser` 固定加载 Java language；
- CLI 只处理内置 Java Juliet 目录。

因此，多语言结果属于论文实现能力，不等于当前 artifact 已提供开箱即用的多语言前端。

### 13.5 安全执行风险

路径验证器会把 LLM 生成的 Python 直接传给：

```python
subprocess.run(["python", "-c", solving_program], ...)
```

source/sink 合成阶段也会生成和执行 Python。公开代码没有展示强隔离沙箱。因此复现时应：

- 在一次性容器或受限虚拟机中运行；
- 不挂载敏感凭证、SSH agent、生产源码或可写宿主目录；
- 给网络、文件系统、CPU、内存和执行时间设置限制；
- 对生成脚本做 AST allowlist，只允许 Z3 构造、基础表达式和受控输出；
- 不把不可信仓库内容与高权限 shell 环境组合运行。

这不是论文精度问题，而是把“LLM 合成工具”落地到生产系统时必须补上的执行安全边界。

## 14. 复现指南

### 14.1 最小目标

建议先复现官方 10 个 demo，而不是立即跑 `all`。这可以验证：

- Tree-sitter Java grammar 是否构建成功；
- extractor 是否成功合成；
- OpenAI 调用是否正常；
- Z3 脚本是否能得到 SAT/UNSAT；
- `log/` 是否产生报告和 token/time 统计。

### 14.2 推荐命令

以下命令依据官方 README，但把 solver flag 修正为源码实际接受的名称：

```bash
git clone https://github.com/chengpeng-wang/LLMDFA.git
cd LLMDFA

conda create --name llmdfa python=3.10
conda activate llmdfa
pip install -r requirements.txt

cd lib
python build.py

export OPENAI_API_KEY='<set-in-shell-secret-store>'

cd ../src
sh run_extractor_synthesizer.sh

python run_llmdfa.py \
  --bug-type xss \
  --model-name gpt-4o-mini \
  -syn-parser \
  -fscot \
  -syn-solver \
  --solving-refine-number 3 \
  --analysis-mode single
```

不要把 API key 写进脚本、Markdown、命令历史或仓库文件。

### 14.3 复现前检查

```bash
python run_llmdfa.py -h
python -c 'import tree_sitter, z3, openai; print("deps ok")'
test -f ../lib/build/my-languages.so
```

当前 CLI 的模型 allowlist 只有 `gpt-3.5-turbo`、`gpt-4-turbo`、`gpt-4o-mini`。即使 OpenAI API 支持更新模型，也需要先修改研究原型的 allowlist 才能使用；复现实验时则应优先固定原论文模型快照或明确记录替代模型。

### 14.4 应记录的复现实验元数据

- Git commit；
- Python、Tree-sitter、Z3、OpenAI SDK 版本；
- 模型完整 ID 和服务端日期；
- temperature；
- source/sink extractor hash；
- prompt/spec 文件 hash；
- 每阶段 input/output tokens；
- extractor 修复次数；
- solver 脚本修复次数与 fallback 次数；
- 每个候选的摘要边、路径条件、生成公式和 SAT/UNSAT；
- 总成本、时延、失败率。

只有保留这些中间信息，才能判断结果变化来自模型、prompt、抽取器、求解编码还是数据集。

## 15. 对 `vvaharness` 的直接启示

当前 `vvaharness` 已有 S0 静态 source-to-sink seed、S1-S8 LLM 分析流水线和 S6 对抗验证，但 S0 的 CFG 字段仍是预留结构，尚未填充分支 CFG，也不声称路径敏感。LLMDFA 最适合补在“静态候选路径”和“对抗验证”之间，而不是替换整个流水线。

```mermaid
flowchart LR
    A["S0 规则/静态 taint seed"]
    B["调用图与 source-to-sink 候选"]
    C["函数切片 + 可缓存摘要"]
    D["上下文匹配的路径拼接"]
    E["分支 CFG / 条件抽取"]
    F["受限公式翻译 + Z3"]
    G["带 provenance 的可行/不可行/未知"]
    H["S5 证据门控"]
    I["S6 对抗验证"]

    A --> B --> C --> D --> E --> F --> G --> H --> I
```

### 15.1 最值得借鉴的五点

1. **把 LLM 输出变成中间证据**：摘要边、分支条件、SMT 公式和求解结果都应持久化，而不是只保存最终“有漏洞”。
2. **函数级摘要缓存**：以文件 hash、函数 span、规则版本、模型和 prompt hash 为 key 缓存摘要，避免同一函数被多个阶段重复分析。
3. **传统算法负责全局一致性**：让 call/return 匹配、图遍历、去重和路径拼接保持确定性；LLM 只回答局部语义问题。
4. **三值验证而非强行二值化**：路径结果应为 `FEASIBLE / INFEASIBLE / UNKNOWN`。脚本失败时不要静默退回 LLM 并当成同等证据。
5. **按证据强度分级**：`Z3-UNSAT`、动态 PoC 成功、静态可达、LLM 推断应标明不同 provenance 和置信级别。

### 15.2 不建议原样照搬的部分

- 不应在高权限宿主环境直接执行模型生成的 Python；
- 不应让 LLM 自由翻译任意表达式后就把 Z3 结果叫作“证明”；
- 不应在 solver 失败后自动转成肯定/否定的 LLM 结论；
- 不应对整仓库所有 start/end 对做笛卡尔积调用；
- 不应只用自然语言解释作为摘要依据，应附源码 span、变量定义/使用链和静态图证据；
- 不应把研究基准上的 precision/recall 直接当成生产扫描 SLA。

### 15.3 一个适合 harness 的最小可行方案

第一期可以只做 Java/Python 的 DBZ、命令注入或路径穿越候选：

1. S0 继续用已有规则定位 source、sink 和初始 taint trace；
2. 只对 S0/S4 已产生的高风险候选做向后/向前切片；
3. 在切片函数内生成结构化摘要：`from`, `to`, `transfer_kind`, `file`, `line`, `explanation`, `confidence`；
4. 用现有调用图确定性拼接，并校验 call/return 上下文；
5. 首期只支持可白名单翻译的条件：数值比较、布尔连接、空值、简单字符串相等；
6. 公式翻译优先使用确定性 AST translator，LLM 只用于提出候选语义；
7. 对 LLM 生成的公式做 AST allowlist、变量绑定检查和差分测试；
8. Z3 返回 `UNSAT` 时记录 unsat core/约束来源，返回 `UNKNOWN` 时交给 S6 人工式对抗验证；
9. 把 trace、公式、结果写入 Finding evidence，最终仍标为 triage candidate。

### 15.4 应新增的评估指标

除了最终 precision/recall，还应单独统计：

- source/sink extraction precision/recall；
- 函数摘要边 precision/recall；
- 跨过程 trace 完整率；
- 条件抽取覆盖率；
- 公式编码语义正确率；
- solver 首次成功率、修复次数、fallback/UNKNOWN 比例；
- 每条已验证候选 token、美元成本和墙钟时间；
- 缓存命中率；
- `UNSAT` 剪掉的误报比例；
- 因错误 `UNSAT` 造成的漏报比例；
- 生成代码沙箱违规数。

其中“公式编码语义正确率”和“错误 UNSAT 导致的漏报”比单看 solver 执行成功率更重要。

## 16. 可继续研究的方向

### 16.1 从自由生成 Z3 脚本改为受限 IR

让 LLM 输出 JSON/DSL：

```json
{
  "variables": [{"name": "x", "sort": "Int"}],
  "constraints": [
    {"op": "eq", "lhs": "x", "rhs": 0},
    {"op": "gt", "lhs": {"op": "abs", "arg": "x"}, "rhs": 1}
  ]
}
```

再由可信编译器把 DSL 转成 Z3。这样可以：

- 阻止任意代码执行；
- 做 schema 校验和运算符 allowlist；
- 保留源码到约束的映射；
- 方便做单元测试、重放和 unsat core 展示。

### 16.2 用传统分析器给 LLM 提供边界，而不是事后兜底

比“LLM 先分析，工具后验证”更稳的方式是：

- 静态分析先生成 def-use、alias 候选和程序切片；
- LLM 只处理传统分析不易建模的库语义和自定义 sanitizer；
- 新语义经测试后沉淀为可复用规则；
- 之后同类代码不再调用 LLM。

这会把模型从在线判定器逐渐变成规则归纳器。

### 16.3 对摘要做多证据一致性校验

每条 LLM 摘要边至少可以检查：

- 是否存在词法上合理的 def-use 顺序；
- source/sink 是否位于互斥控制流区域；
- 变量是否在中间被覆盖；
- 类型是否兼容；
- 是否能被轻量 symbolic execution 或 dynamic trace 证实；
- 多模型/多 prompt 结论是否一致。

只有通过最低证据门槛的摘要边才进入跨过程拼接，可减少错误的级联放大。

## 17. 学习检查题

1. LLMDFA 为什么不直接让 LLM 输出整个程序的数据流图？
2. source/sink 抽取器“固定后确定性”与“抽取语义正确”有什么区别？
3. 函数摘要的起点/终点集合为什么要包含参数、实参、返回值和调用输出？
4. 上下文敏感性主要由 LLM 还是由传统算法实现？
5. `Z3 = SAT` 为什么不能直接证明路径在真实程序中可执行？
6. 把 `abs(x)>1` 错译为两个不等式的合取，为什么可能得到“结论对、理由错”？
7. NoSynVal 在 XSS/OSCI 上差异小，能否说明 SMT 没有价值？
8. TaintBench 的 80/203 子集会如何限制外推？
9. 如果把 LLMDFA 接到大仓库扫描器中，哪个阶段最需要缓存和切片？
10. 生产系统应如何处理 solver 失败：fallback 到 LLM、判为安全、判为漏洞，还是返回 UNKNOWN？为什么？

## 18. 一页速记

| 维度 | LLMDFA 要点 |
|---|---|
| 论文定位 | LLM 驱动、免编译、可定制的数据流分析 |
| 核心分解 | source/sink 抽取 → 函数内摘要 → 路径可行性验证 |
| LLM 角色 | 合成 Tree-sitter/Z3 工具；判断局部数据流摘要 |
| 传统工具角色 | AST 解析、调用/分支信息、跨过程图搜索、SMT 求解 |
| 上下文敏感 | 摘要拼接时匹配 call/return context |
| 路径敏感 | 对候选 trace 的部分条件做 SMT 辅助过滤 |
| 最大优点 | 比端到端 prompting 更可控、更可解释，适合不完整代码与定制任务 |
| 最大瓶颈 | 函数摘要幻觉和路径条件编码错误 |
| 形式化保证 | 无 soundness/completeness 保证；Z3 只保证已编码公式的求解 |
| 生产化关键 | 切片、缓存、三值结果、证据 provenance、受限 DSL、沙箱 |
| 对 harness 的价值 | 填补 S0 静态候选与 S6 对抗验证之间的路径敏感证据层 |

## 19. 资料与引用

- [NeurIPS 2024 官方论文页](https://proceedings.neurips.cc/paper_files/paper/2024/hash/ed9dcde1eb9c597f68c1d375bbecf3fc-Abstract-Conference.html)
- [NeurIPS 2024 会议版 PDF](https://proceedings.neurips.cc/paper_files/paper/2024/file/ed9dcde1eb9c597f68c1d375bbecf3fc-Paper-Conference.pdf)
- [arXiv:2402.10754 v2](https://arxiv.org/abs/2402.10754)
- [LLMDFA 官方 GitHub 仓库](https://github.com/chengpeng-wang/LLMDFA)
- [固定提交下的运行入口](https://github.com/chengpeng-wang/LLMDFA/blob/fca638790cc0a5cc49afd9d6bc31d1f04efc4af5/src/run_llmdfa.py)
- [固定提交下的跨过程引擎](https://github.com/chengpeng-wang/LLMDFA/blob/fca638790cc0a5cc49afd9d6bc31d1f04efc4af5/src/engine/DFA.py)
- [固定提交下的路径验证器](https://github.com/chengpeng-wang/LLMDFA/blob/fca638790cc0a5cc49afd9d6bc31d1f04efc4af5/src/LMAgent/flow/inter_flow_validator.py)

引用论文时可使用官方页提供的 BibTeX/DOI：`10.52202/079017-4181`。
