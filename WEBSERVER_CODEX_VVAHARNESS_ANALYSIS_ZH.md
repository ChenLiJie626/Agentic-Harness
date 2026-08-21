# WebServer 样例：Codex × vvaharness 接入评估与代码安全预审

> 分析对象：[`linyacool/WebServer/WebServer`](https://github.com/linyacool/WebServer/tree/master/WebServer)  
> 固定版本：`7e18602f15c5c64e006091aa03e04b927c255983`  
> 分析日期：2026-08-14  
> 结论性质：**Codex 只读源码预审，不是 vvaharness S0～S9 正式扫描报告。** 发现仍是待复核候选，不应直接视为已确认 CVE。

---

## 1. 结论先行

### 1.1 能否接入 Codex？

需要区分三种“接入 Codex”：

| 含义 | 当前是否可行 | 说明 |
|---|---|---|
| Codex 作为外层操作员，安装、配置并运行 vvaharness | 可以 | 本次就是由 Codex 完成安装、`setup/doctor`、`estimate` 和源码预审 |
| vvaharness 直接调用 Codex CLI 作为某个 `via:` 后端 | 当前不可以 | 项目没有 `via: codex`，也没有调用 `codex exec` 的后端代码 |
| vvaharness 的 `via: openai` 使用 Codex 专用模型 | 当前不兼容 | 项目调用 Chat Completions；官方 GPT-5-Codex 页面说明该模型只支持 Responses API |

项目中的名称容易造成误解：

- `vvaharness/util/environment.py:105` 把本机 `codex` 和 `via:openai` 显示在同一行；
- 但真正的 OpenAI 后端位于 `vvaharness/backends/oai.py`；
- `vvaharness/backends/oai.py:292`、`:511` 和 `:597` 调用的是 `client.chat.completions.create(...)`；
- 它使用 `OPENAI_API_KEY`，不会复用 Codex App/CLI 的会话作为模型后端。

因此，准确说法是：

> **Codex 可以操作 vvaharness，但当前 release 不能把 Codex CLI 或 Responses-only Codex 模型直接插入 vvaharness 的阶段角色。**

### 1.2 本次为什么没有启动正式 S1～S9 扫描？

本机环境状态：

- Codex CLI 已安装并登录；
- `OPENAI_API_KEY` 已配置；
- Python 3.11 临时隔离环境和 vvaharness 1.2.0 已安装；
- `full.yaml` 的 `ANTHROPIC_SDK_API_KEY` 未配置；
- Claude CLI 已安装，但没有检测到可用登录。

`vvaharness doctor --config vvaharness/config/profiles/full.yaml` 的结果为：

```text
19 ok · 14 warning(s) · 1 blocking issue(s)
✗ via:sdk credential ANTHROPIC_SDK_API_KEY not set
[probe] skipped
```

已发布的 `full.yaml` 是混合 profile：部分角色走 OpenAI，S1/S4/S7/S10 等角色仍走 Anthropic SDK/Claude。仓库操作规范禁止临时手写“全 OpenAI 配置”绕过环境错误，因此本次没有强行启动付费扫描，也没有修改 vvaharness 产品源码。

### 1.3 目标规模

对用户指定的 `WebServer/` 子目录执行了零成本 `estimate`：

```text
code files       : 42
bytes            : 87,614
~input tokens    : 21,903
```

目标约 3,295 行 C/C++，规模适合完整审计。完整流水线会在多个阶段重复读取文件，实际 token 使用会是 21,903 的数倍。

### 1.4 预审结果摘要

本次只读预审得到以下高可信候选：

| ID | 严重度建议 | 候选问题 | 主要影响 |
|---|---|---|---|
| WS-01 | 高 | 未限制文档根目录导致路径穿越/任意本地文件读取 | 机密性 |
| WS-02 | 高 | 非法或超大 `Content-length` 触发未捕获 C++ 异常 | 远程进程终止/可用性 |
| WS-03 | 高 | 分片 HTTP 头使状态机复用失效的 `-1` 局部索引 | 未定义行为、崩溃、可用性 |
| WS-04 | 中高 | 请求行、Header 总量和 Body 缺少总体大小上限 | 内存耗尽/远程拒绝服务 |
| WS-05 | 中 | 整个静态文件复制进单连接输出缓冲区 | 内存放大/并发拒绝服务 |
| WS-06 | 中 | 原始请求写入日志，且默认日志可能被静态文件处理器读取 | 敏感信息泄露、日志注入 |
| WS-07 | 中（依赖部署） | HTTP 方法与请求行采用子串匹配 | 代理/后端解析差异、策略绕过 |

---

## 2. 目标项目架构

该项目是一个 C++11 静态 Web Server，采用 Reactor 模式、非阻塞 Socket 和 Linux epoll。

```mermaid
flowchart LR
    C["远程客户端"] --> L["listen socket"]
    L --> S["Server::handNewConn"]
    S --> P["EventLoopThreadPool 轮询分发"]
    P --> E["工作线程 EventLoop"]
    E --> EP["Epoll"]
    EP --> CH["Channel::handleEvents"]
    CH --> H["HttpData"]
    H --> U["Util::readn / writen"]
    H --> F["stat / open / mmap 静态文件"]
    E --> T["TimerManager"]
    H --> LG["AsyncLogging"]
```

### 2.1 主流程

1. [`Main.cpp`](https://github.com/linyacool/WebServer/blob/7e18602f15c5c64e006091aa03e04b927c255983/WebServer/Main.cpp#L10-L49) 解析线程数、端口和日志路径；
2. [`Server.cpp`](https://github.com/linyacool/WebServer/blob/7e18602f15c5c64e006091aa03e04b927c255983/WebServer/Server.cpp#L11-L77) 创建监听 Socket，在主 EventLoop 中接受连接；
3. 新连接按 Round Robin 分发到 `EventLoopThreadPool`；
4. `Channel` 封装 fd 与读写回调；
5. `HttpData` 保存每个连接的 HTTP 解析状态和输入/输出缓冲区；
6. `TimerManager` 通过小根堆管理连接过期；
7. `AsyncLogging` 用大缓冲区和后台线程写日志。

### 2.2 设计优点

- 非阻塞 I/O 与 epoll ET 模式适合高并发连接；
- 每个连接用 `shared_ptr/weak_ptr` 管理，减少明显的悬空对象；
- 通过 eventfd 唤醒工作线程，任务入队逻辑清晰；
- 静态资源读取使用 `mmap`，避免手写循环读取文件；
- 异步日志避免业务线程直接等待磁盘；
- 状态机把 URI、Header、Body 与响应分析分开，设计意图是合理的。

主要问题不是总体架构，而是**输入边界、路径边界和状态机跨网络分片的正确性不足**。

---

## 3. WS-01：路径穿越导致任意本地文件读取

**严重度建议：高**  
**CWE：CWE-22（Path Traversal）/ CWE-23（Relative Path Traversal）**  
**置信度：高**

### 3.1 证据链

请求路径直接进入 `fileName_`：

- [`HttpData.cpp:320-394`](https://github.com/linyacool/WebServer/blob/7e18602f15c5c64e006091aa03e04b927c255983/WebServer/HttpData.cpp#L320-L394)
- `fileName_ = request_line.substr(pos + 1, _pos - pos - 1);`

随后没有规范化、没有拒绝 `..`、没有固定 document root，就直接进入文件系统操作：

- [`HttpData.cpp:546-578`](https://github.com/linyacool/WebServer/blob/7e18602f15c5c64e006091aa03e04b927c255983/WebServer/HttpData.cpp#L546-L578)
- `stat(fileName_.c_str(), &sbuf)`
- `open(fileName_.c_str(), O_RDONLY, 0)`

Source 到 Sink：

```text
HTTP request-target
  → request_line
  → fileName_
  → stat(fileName_)
  → open(fileName_, O_RDONLY)
  → mmap
  → HTTP response
```

### 3.2 可利用条件

攻击者只需能够连接服务器。类似下列原始请求会让服务器尝试读取工作目录之外的文件：

```http
GET /../../../../etc/passwd HTTP/1.1
Host: example

```

客户端库可能会规范化 `..`，但攻击者可以直接发送原始 TCP/HTTP 字节。能读取哪些文件取决于服务器进程权限和启动工作目录。

### 3.3 额外泄漏面

默认日志路径是 `./WebServer.log`。如果服务器从包含日志的目录启动，`GET /WebServer.log` 甚至不需要 `..` 就可能读取请求日志。构建产物、配置文件、私钥、源码和其他同权限文件也可能暴露。

### 3.4 修复方向

1. 启动时配置一个绝对 document root；
2. 对 URL 做一次严格、统一的百分号解码；
3. 使用 `std::filesystem::weakly_canonical(root / relative_path)`；
4. 验证规范化结果仍在 `root` 内；
5. 拒绝绝对路径、NUL、`..`、反斜杠混淆和平台特殊路径；
6. 使用 `openat` + `O_NOFOLLOW` 或逐层安全打开，防止符号链接逃逸；
7. 日志和应用秘密必须位于 document root 之外。

示意逻辑：

```cpp
candidate = weakly_canonical(document_root / decoded_relative_path);
if (!is_descendant(candidate, document_root)) {
    return forbidden;
}
```

只做字符串搜索 `".."` 不够，因为编码、符号链接和路径分隔符仍可能绕过。

---

## 4. WS-02：`std::stoi` 异常可终止整个服务器进程

**严重度建议：高**  
**CWE：CWE-248（Uncaught Exception）/ CWE-20（Improper Input Validation）**  
**置信度：高**

### 4.1 证据链

POST 请求的 Content-Length 被直接转换成 `int`：

- [`HttpData.cpp:221-232`](https://github.com/linyacool/WebServer/blob/7e18602f15c5c64e006091aa03e04b927c255983/WebServer/HttpData.cpp#L221-L232)

```cpp
content_length = stoi(headers_["Content-length"]);
```

`std::stoi` 可以抛出：

- `std::invalid_argument`：内容不是数字；
- `std::out_of_range`：数字超出 `int` 范围。

调用链上没有 `try/catch`：

- [`Channel.h:59-77`](https://github.com/linyacool/WebServer/blob/7e18602f15c5c64e006091aa03e04b927c255983/WebServer/Channel.h#L59-L77) 调用 `handleRead()`；
- [`EventLoop.cpp:92-108`](https://github.com/linyacool/WebServer/blob/7e18602f15c5c64e006091aa03e04b927c255983/WebServer/EventLoop.cpp#L92-L108) 直接遍历并执行 `handleEvents()`。

异常穿过工作线程入口时会触发 `std::terminate`，通常导致整个进程退出，而不只是关闭当前连接。

### 4.2 触发思路

```http
POST / HTTP/1.1
Host: example
Content-length: not-a-number

```

或发送长度不超过 Header 单值 255 字节、但远超 `int` 范围的十进制数字。

### 4.3 修复方向

- 不使用可抛异常的宽松转换；
- 使用 `std::from_chars`，同时检查错误码和是否完整消费字符串；
- 使用无符号 64 位临时值；
- 明确设置 `MAX_BODY_SIZE`；
- 拒绝负数、前后空格、符号、重复 Content-Length 和溢出；
- 在连接级回调边界加最后一道异常保护，异常只能关闭当前连接，不能杀死进程。

```cpp
auto [end, ec] = std::from_chars(first, last, length);
if (ec != std::errc{} || end != last || length > MAX_BODY_SIZE) {
    return bad_request;
}
```

---

## 5. WS-03：分片 Header 导致无效迭代器与未定义行为

**严重度建议：高**  
**CWE：CWE-20 / CWE-119（Improper Restriction of Operations within Memory Buffer）**  
**置信度：中高；建议在 Linux + ASan 下动态确认**

### 5.1 根因

Header 解析器把状态 `hState_` 保存在对象中，以支持网络分片；但字段偏移只保存在函数局部变量中：

- [`HttpData.cpp:397-403`](https://github.com/linyacool/WebServer/blob/7e18602f15c5c64e006091aa03e04b927c255983/WebServer/HttpData.cpp#L397-L403)

```cpp
int key_start = -1, key_end = -1, value_start = -1, value_end = -1;
```

如果第一次读取停在 Header value 中间：

1. `hState_` 保持为 `H_VALUE`；
2. 函数返回 `PARSE_HEADER_AGAIN`；
3. 下一批字节到来后，函数重新进入；
4. `key_start`、`key_end` 和 `value_start` 又被初始化为 `-1`；
5. 但状态直接从 `H_VALUE` 继续；
6. 遇到 CRLF 后，代码使用这些 `-1` 偏移构造字符串。

危险操作位于：

- [`HttpData.cpp:433-447`](https://github.com/linyacool/WebServer/blob/7e18602f15c5c64e006091aa03e04b927c255983/WebServer/HttpData.cpp#L433-L447)

```cpp
string key(str.begin() + key_start, str.begin() + key_end);
string value(str.begin() + value_start, str.begin() + value_end);
```

`begin() - 1` 是无效迭代器，行为未定义，可能表现为崩溃、超大长度异常或错误 Header。

### 5.2 为什么远程攻击者可以控制分片

TCP 是字节流，不保证一次 `read()` 对应一行 Header。攻击者可以先发：

```text
GET / HTTP/1.1\r\nX-Test: abc
```

等待服务器完成一次非阻塞读取后，再发：

```text
def\r\n\r\n
```

正常网络拥塞也可能自然产生这种分片，因此这不仅是恶意输入问题，也是协议实现正确性问题。

### 5.3 同一区域的另一个类型错误

URI 解析把 `std::string::find` 的结果存入 `size_t`，却用 `< 0` 判断未找到：

- [`HttpData.cpp:320-394`](https://github.com/linyacool/WebServer/blob/7e18602f15c5c64e006091aa03e04b927c255983/WebServer/HttpData.cpp#L320-L394)

`size_t` 是无符号类型，`pos < 0` 永远为假。正确写法应比较 `std::string::npos`。这会让不完整请求行走入错误分支，加剧异常或错误解析。

### 5.4 修复方向

- 最简单可靠的方式：只有在缓冲区中找到完整 `\r\n` 后，才解析一整行；
- 不在跨调用状态中保存仅部分必要信息；
- 若保留逐字符状态机，所有 offset 都必须成为 `HttpData` 成员，并在 `reset()` 中一致重置；
- 所有索引使用 `std::string::size_type`，未找到时显式比较 `npos`；
- 在 ASan/UBSan 下加入“每一个字节位置都可能断包”的参数化测试。

---

## 6. WS-04：请求没有总体大小限制，可造成内存拒绝服务

**严重度建议：中高**  
**CWE：CWE-400（Uncontrolled Resource Consumption）**  
**置信度：高**

### 6.1 证据链

Socket 读取函数持续把字节附加到 `std::string`，直到 EAGAIN：

- [`Util.cpp:39-65`](https://github.com/linyacool/WebServer/blob/7e18602f15c5c64e006091aa03e04b927c255983/WebServer/Util.cpp#L39-L65)

```cpp
inBuffer += std::string(buff, buff + nread);
```

代码没有设置：

- 最大请求行长度；
- 最大 Header 总字节数；
- 最大 Header 数量；
- 最大 Header key 长度；
- 最大 Body 长度；
- 每连接输入缓冲区上限；
- 全局输入内存预算。

虽然单个 Header value 有 255 字节判断，但攻击者可以发送大量 Header，或发送超长 key。Body 长度也只与客户端声明值比较，没有最大值。

### 6.2 放大因素

[`HttpData.cpp:322`](https://github.com/linyacool/WebServer/blob/7e18602f15c5c64e006091aa03e04b927c255983/WebServer/HttpData.cpp#L320-L329) 还有一个未使用的完整复制：

```cpp
string cop = str;
```

大请求行会瞬时再复制一份缓冲区。

### 6.3 修复方向

建议至少设置：

```text
MAX_REQUEST_LINE = 8 KiB
MAX_HEADER_BYTES = 32 KiB
MAX_HEADER_COUNT = 100
MAX_BODY_BYTES   = 按业务设定
MAX_PIPELINE_REQUESTS = 有限值
```

在 `readn` 继续追加前检查剩余预算；超过限制立即返回 413/431 并关闭连接。限制必须在内存已经增长之前执行。

---

## 7. WS-05：整文件复制到输出缓冲区造成响应内存放大

**严重度建议：中**  
**CWE：CWE-400**  
**置信度：高**

### 7.1 证据链

文件先 `mmap`，随后整块复制进 `outBuffer_`：

- [`HttpData.cpp:567-578`](https://github.com/linyacool/WebServer/blob/7e18602f15c5c64e006091aa03e04b927c255983/WebServer/HttpData.cpp#L567-L578)

```cpp
outBuffer_ += string(src_addr, src_addr + sbuf.st_size);
```

这意味着一个 1 GiB 文件会为一个连接创建接近 1 GiB 的用户态字符串。多个慢速客户端同时请求大文件时，未发送部分持续留在每连接 `outBuffer_` 中。

WS-01 又允许攻击者尝试读取 document root 之外的大文件，两者会互相放大。

### 7.2 修复方向

- 响应头与文件内容分离；
- 使用 `sendfile` 或固定大小分块发送；
- 为每连接输出队列设置上限；
- 对可服务文件设置大小限制；
- 在 `stat` 后确认是普通文件；
- 正确处理零长度文件、稀疏文件和文件在 `stat/open` 之间变化的情况。

---

## 8. WS-06：原始请求日志可能泄漏秘密并允许日志注入

**严重度建议：中**  
**CWE：CWE-532（Sensitive Information in Log Files）/ CWE-117（Improper Output Neutralization for Logs）**  
**置信度：中高**

### 8.1 证据

每次读取后，整个当前输入缓冲区被直接写入日志：

- [`HttpData.cpp:155-160`](https://github.com/linyacool/WebServer/blob/7e18602f15c5c64e006091aa03e04b927c255983/WebServer/HttpData.cpp#L155-L160)

```cpp
LOG << "Request: " << inBuffer_;
```

这可能记录：

- Cookie；
- Authorization；
- 查询参数中的 token；
- POST body；
- 攻击者控制的 CR/LF 和控制字符。

日志默认写到 `./WebServer.log`，并可能被 WS-01 的静态文件处理器重新读取。

### 8.2 限制说明

`LogStream` 的单条缓冲区只有 4,000 字节，超大字符串可能被整个忽略，而不是无限写入。这降低了单条日志的磁盘放大，但不解决典型请求的秘密泄漏和日志伪造。

### 8.3 修复方向

- 只记录 method、规范化路径、状态码、响应大小、延时和生成的 request ID；
- 默认不记录 Header 和 Body；
- 如必须记录，显式屏蔽 Authorization、Cookie、token、password；
- 转义 CR、LF、ESC 和其他控制字符；
- 日志目录位于 document root 之外；
- 配置文件权限、轮转、总量上限和保留周期。

---

## 9. WS-07：请求方法使用子串匹配，存在解析差异风险

**严重度建议：中，依赖反向代理或安全网关部署**  
**CWE：CWE-444（Inconsistent Interpretation of HTTP Requests）**  
**置信度：中**

### 9.1 证据

[`HttpData.cpp:335-348`](https://github.com/linyacool/WebServer/blob/7e18602f15c5c64e006091aa03e04b927c255983/WebServer/HttpData.cpp#L335-L348) 使用：

```cpp
request_line.find("GET")
request_line.find("POST")
request_line.find("HEAD")
```

它没有要求方法必须位于请求行开头，也没有检查方法后紧跟一个空格。因此 `XGET ...` 等畸形方法可能被后端当作 GET。

### 9.2 风险条件

如果前端代理、WAF 或权限规则把 `XGET` 当成未知方法，但仍转发给后端，而后端当成 GET，就可能出现方法级安全策略不一致。单机直接暴露时，影响更多表现为协议解析不严格。

### 9.3 修复方向

- 按空格拆分完整 request-line；
- 精确比较 method token；
- 只接受 `METHOD SP request-target SP HTTP-version CRLF`；
- 拒绝重复空格、控制字符和不支持方法；
- 如果位于代理后，采用与代理一致的 HTTP 规范和畸形请求拒绝策略。

---

## 10. 其他稳健性观察

以下问题值得修复，但本次没有单独定为主要安全 finding：

1. `stat` 和 `open` 分离，存在 TOCTOU；应安全打开后对 fd 使用 `fstat`；
2. `mmap` 失败分支对 `MAP_FAILED` 调用 `munmap`，没有意义；
3. 零长度文件 `mmap(..., 0, ...)` 通常失败并被错误返回 404；
4. Header 名大小写敏感，而 HTTP Header 名应大小写不敏感；
5. 重复 Header 被 `std::map` 后值覆盖，未检测冲突 Content-Length；
6. Keep-Alive 最长保留 5 分钟，没有每 IP 配额；
7. Timer 使用 `tv_sec % 10000`，约每 2.78 小时发生时间基准回绕；
8. `localtime()` 在多线程日志中不是线程安全接口；
9. 构建配置没有显式启用 ASLR/PIE、栈保护、FORTIFY、RELRO 等发布硬化选项；
10. 当前项目面向 Ubuntu 14.04 / g++ 4.8，依赖和编译基线已经非常旧。

---

## 11. vvaharness 对这个 C++ 样例的适配度

### 11.1 能覆盖什么

- S1 能建立真实文件清单、识别 C/C++ 和调查模块；
- S2 能从 README、入口和网络服务器特征建立威胁模型；
- S3 的 catch-all 可以确保所有目标文件进入审计任务；
- S4 的语义审计适合发现路径穿越、解析异常和内存放大；
- S6 可以用只读工具复核调用链；
- S7/S8 可以合并根因、形成“畸形请求 → 进程崩溃”等攻击链；
- S9 可以生成 Markdown 与 SARIF。

### 11.2 关键限制：S0 不支持 C++

`vvaharness/pipeline/stages/callgraph_engine/__init__.py` 当前声明的 S0 插件范围是：

```text
Python, Java, JavaScript, TypeScript, Go, C#
```

C/C++ 会被识别为 `c-cpp`，但不在 S0 `LANG_PLUGINS` 中，因此 S0 返回空种子。`full.yaml` 本身也没有开启 S0，并继承较弱的 regex 调用图。

这不代表整个扫描不能处理 C++，但意味着：

- 没有 S0 Source→Sink 静态污点种子；
- S3 的 taint chunk 优势有限；
- 主要依赖 S1 调查、S3 catch-all 和 S4/S6 模型语义；
- 结果成本与漏报风险都会比 Python/Java 等 S0 已支持语言更高。

### 11.3 最适合这份样例的检测重点

如果正式扫描跑通，应重点观察：

- `HttpData.cpp`：网络输入、状态机、路径和静态文件响应；
- `Util.cpp`：读写循环和资源上限；
- `Channel.h` / `EventLoop.cpp`：异常是否穿过回调边界；
- `Server.cpp`：连接配额与 fd 生命周期；
- `Timer.cpp`：超时和回绕；
- `base/Logging.cpp`：不可信数据写日志。

---

## 12. 如何让正式 vvaharness 扫描继续

### 路径 A：不修改产品，使用已发布 `full.yaml`

在 shell 或 `.env` 中配置所需凭据，不要把密钥写进源码或 profile：

```bash
export OPENAI_API_KEY=...
export ANTHROPIC_SDK_API_KEY=...
```

然后从 vvaharness 项目目录执行：

```bash
vvaharness doctor \
  --config vvaharness/config/profiles/full.yaml

vvaharness estimate \
  --repo /path/to/WebServer/WebServer

vvaharness scan \
  --repo /path/to/WebServer/WebServer \
  --application-id linyacool-webserver-sample \
  --config vvaharness/config/profiles/full.yaml \
  --stop-after s9
```

`--stop-after s9` 很重要：只生成检测报告和 SARIF，不进入会修改目标代码的 S10。

### 路径 B：真正增加 Codex 后端（产品开发工作）

这需要项目维护者正式实现并发布，不能在一次扫描中临时改源码绕过：

1. 新增 `via: codex`；
2. 使用官方支持的 `codex exec --json --ephemeral` 或 Codex SDK；
3. 检测阶段强制 read-only sandbox；
4. 把 JSONL 事件转换成项目统一的 `prompt/agentic` 返回值；
5. 映射预算、超时、取消、工具权限和 token 统计；
6. 为 prompt injection、路径 jail、坏 JSON、进程中断加入测试；
7. 发布配套的只读 Codex profile。

官方 Codex 文档说明 `codex exec` 可用于脚本/CI，支持 JSON Lines 输出，默认运行在只读 sandbox 中，因此从技术上适合作为未来适配器基础。但这不是当前仓库已经实现的能力。

### 路径 C：把 `via: openai` 升级为 Responses API

另一条产品路线是增加 Responses API adapter，再选择官方当前支持的 coding model。需要注意：不能只把模型 ID 改成 Codex 模型，因为当前 `oai.py` 的请求结构、工具循环和流式事件都按 Chat Completions 编写。

---

## 13. 建议的修复优先级

```text
P0  WS-01：固定 document root + canonical path + 禁止 symlink 逃逸
P0  WS-02：严格 Content-Length 解析 + 最大 Body + 回调异常边界
P0  WS-03：重写可分片 HTTP 行解析器 + ASan/UBSan 断包测试
P1  WS-04：请求行/Header/Body/连接总内存上限
P1  WS-05：sendfile/分块输出 + 输出队列上限
P1  WS-06：结构化、脱敏、不可被 Web 访问的日志
P2  WS-07：严格 request-line 语法和代理一致性
```

建议先完成前三项，再做压力测试和模糊测试。HTTP 解析器适合使用 libFuzzer/AFL++，并启用：

```text
-fsanitize=address,undefined
-fno-omit-frame-pointer
```

测试语料至少覆盖：

- 请求行在每个字节处断包；
- Header key/value 在每个字节处断包；
- 空、负数、溢出、重复和大小写变化的 Content-Length；
- `..`、百分号编码、反斜杠、符号链接；
- 大文件、零长度文件和文件替换竞态；
- 多个 pipeline 请求与慢速客户端。

---

## 14. 最终判断

这份样例的架构适合作为学习 Reactor、epoll、非阻塞 I/O 和异步日志的项目，但 HTTP 解析和静态文件边界还没有达到可直接暴露在不可信网络中的安全水平。

本次最值得优先确认的攻击面是：

```text
远程请求路径 → fileName_ → stat/open/mmap → 任意文件响应
远程 Content-length → std::stoi → 未捕获异常 → 进程终止
TCP 分片 Header → 持久状态 + 已重置局部索引 → 无效迭代器
无限输入/大文件 → inBuffer_/outBuffer_ → 内存耗尽
```

vvaharness 可以在凭据满足后继续做 S1～S9 语义审计，但由于样例为 C++、S0 当前没有 C++ 插件，正式结果也必须明确标注静态种子覆盖不足，并结合动态模糊测试确认解析器问题。
