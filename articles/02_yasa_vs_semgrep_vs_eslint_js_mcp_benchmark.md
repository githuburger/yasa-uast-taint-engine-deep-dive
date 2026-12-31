# YASA vs Semgrep OSS vs ESLint-Plugin-Security：JavaScript/TypeScript 与 MCP 智能体场景静态污点分析量化横评

> **评测元信息**
> - **评测对象**：`YASA v0.3.3` vs `Semgrep OSS v1.190.0` vs `ESLint v8.57.1 + eslint-plugin-security v4.2.1`
> - **评测语料库**：[`benchmarks/js_mcp_corpus/`](../benchmarks/js_mcp_corpus/)（24 个独立可复现用例：16 正例 TP + 8 负例 TN，覆盖 4 类典型架构场景）
> - **复现脚本与原始数据**：[`benchmarks/run_js_mcp_benchmark.py`](../benchmarks/run_js_mcp_benchmark.py) ｜ [`benchmarks/js_mcp_benchmark_results.json`](../benchmarks/js_mcp_benchmark_results.json)
> - **对应社区任务**：[`antgroup/YASA-Engine` Issue #60](https://github.com/antgroup/YASA-Engine/issues/60)

---

## 一、 评测概述

在现代 Node.js 全栈应用与基于 Model Context Protocol（MCP）的 AI 智能体工具链中，JavaScript 与 TypeScript 代码呈现出三大显著工程特征：**TypeScript ESM 免编译跨模块导入**（`import { fn } from './mod.js'` 指向物理 `.ts` 源文件）、**面向对象/DTO 属性状态传递**，以及 **高阶回调与 SDK 注册闭包**（如 `McpServer.tool(...)`、`Server.setRequestHandler(...)`）。

为客观评估不同静态分析技术路线在该领域的真实检出能力、误报控制与资源开销，本文选取三款代表性开源静态分析工具开展实机端到端对比评测：

1. **YASA（`v0.3.3`）**：基于统一抽象语法树（UAST）与指令级抽象解释（Abstract Interpretation）的多语言过程间符号执行引擎，具备免编译跨文件模块求值、字段敏感（Field-Sensitive）符号状态追踪与框架入口自采集能力。
2. **Semgrep OSS（`v1.190.0`）**：业界广泛应用的轻量级多语言静态扫描器（社区开源引擎），以单文件内（Intra-file）AST 模式匹配与局部数据流规则为核心。
3. **ESLint（`v8.57.1`）+ `eslint-plugin-security`（`v4.2.1`）**：Node.js 生态最普及的语法级安全 Linter，基于单节点 AST 词法/语法特征识别危险 API 的非常量调用。

---

## 二、 硬件环境与软件版本配置

全部实验在统一 Linux 物理工作站上完成，使用 `/usr/bin/time -v` 与高精度单调时钟采集每个用例及全量批处理模式的真实墙钟耗时（Wall-Clock Time）与进程常驻内存峰值（Peak RSS）：

| 环境维度 | 实测配置详情 |
| :--- | :--- |
| **处理器（CPU）** | 13th Gen Intel(R) Core(TM) i9-13900K（32 逻辑核心，x86_64） |
| **操作系统与内核** | Ubuntu Linux（Kernel `7.0.0-44-generic`, `glibc 2.39`），系统内存 15 GiB |
| **Node.js / Python 运行时** | Node.js `v20.20.2` ｜ Python `3.12.3` |
| **YASA 引擎版本** | `v0.3.3`（上游基线 Commit `59d223494f1de37d4f3277848db241418bfcd068`，集成 TS ESM `.js->.ts` 解析与 JS/TS MCP Checker `2e26840d215c7ad58a0d9c0b17bde19ffbc2b736`） |
| **YASA 启用规则包** | `--checkerPackIds taint-flow-javascript-default,taint-flow-mcp-js` + [`yasa_js_mcp_rule_config.json`](../benchmarks/yasa_js_mcp_rule_config.json) |
| **Semgrep OSS 版本与规则集** | `1.190.0`（合并官方 `p/javascript`、`p/typescript`、`p/nodejs`、`p/security-audit`、`p/owasp-top-ten` 五大规则集，按语言过滤去重后共 **87 条** JS/TS 安全规则，离线确定性运行） |
| **ESLint 版本与解析配置** | `eslint v8.57.1` + `@typescript-eslint/parser` + `eslint-plugin-security v4.2.1`（`plugin:security/recommended-legacy` 全量 15 条内置安全规则） |

---

## 三、 24 用例评测矩阵设计

评测集 [`benchmarks/js_mcp_corpus/`](../benchmarks/js_mcp_corpus/) 按 **“4 大架构场景 × 每场景（4 正例 TP + 2 负例 TN）”** 正交设计，共 24 个独立子工程，聚焦 **命令执行（`CommandExecution`）**、**文件访问（`FileAccess`）** 与 **网络请求（`NetworkEgress`）** 三类高层安全风险域：

| 场景编号与类别 | 用例区间 | 正/负例分布 | 核心考察能力 |
| :--- | :--- | :---: | :--- |
| **Cat 1：Express / Node HTTP 跨函数与闭包传播** | `c01` – `c06` | 4 TP + 2 TN | `req.query` / `req.body` / `req.headers` 经跨文件辅助函数、嵌套词法闭包、对象解构流入危险汇聚点，以及 `path.basename` 净化与纯常量命令负例消解 |
| **Cat 2：TypeScript 多文件 ESM 与类属性传播** | `c07` – `c12` | 4 TP + 2 TN | `"NodeNext"` 规范下 `.js` 导入向 `.ts` 源文件免编译消解、类实例字段 `this.field` 跨方法传递、继承重写链传播，以及白名单分支与 DTO 无关字段（字段敏感性）负例验证 |
| **Cat 3：MCP Server 智能体工具链污点流** | `c13` – `c18` | 4 TP + 2 TN | `@modelcontextprotocol/sdk` 高层 `McpServer.tool` / `registerTool`、低层 `CallToolRequestSchema` 与 `OAuthClientProvider` 跨模块传播（结构化抽象自 `CVE-2026-0755`、`CVE-2025-6514`、`CVE-2025-49596` 真实模式），以及 `ListToolsRequestSchema` 无参处理器与非 SDK 同名对象负例 |
| **Cat 4：分支敏感、Promise 链与高阶函数回调** | `c19` – `c24` | 4 TP + 2 TN | `Promise.resolve().then()` 异步链、`Array.forEach` 迭代回调、高阶函数包装器、可达条件分支传播，以及不可达死分支 `if (false)` 常量重赋值覆盖与高阶净化回调负例 |

---

## 四、 详细执行步骤与命令记录

所有评测流程封装于可一键复现的自动化脚本 [`benchmarks/run_js_mcp_benchmark.py`](../benchmarks/run_js_mcp_benchmark.py)。三款工具针对单用例及全量语料库的实际调用命令如下：

```bash
# 1. YASA v0.3.3 执行命令（产出标准 SARIF 2.1.0 报告 report.sarif 与 scan_summary.json）
node /tmp/yasa_js_bench/yasa_runner/dist/main.js \
  --sourcePath benchmarks/js_mcp_corpus/<case_id> \
  --language javascript \
  --checkerPackIds taint-flow-javascript-default,taint-flow-mcp-js \
  --ruleConfigFile benchmarks/yasa_js_mcp_rule_config.json \
  --report /tmp/yasa_js_bench/run_outputs/yasa_<case_id>

# 2. Semgrep OSS v1.190.0 执行命令（离线加载五大官方规则集合并包，禁用网络遥测抖动）
SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 \
  /tmp/yasa_js_bench/venv/bin/semgrep scan \
  --metrics=off --disable-version-check \
  --config /tmp/yasa_js_bench/semgrep_rules/merged_js_ts_nodejs.yml \
  --json benchmarks/js_mcp_corpus/<case_id>

# 3. ESLint v8.57.1 + eslint-plugin-security v4.2.1 执行命令
/tmp/yasa_js_bench/eslint_env/node_modules/.bin/eslint \
  --no-eslintrc -c /tmp/yasa_js_bench/eslint_env/eslint.bench.json \
  --ext .js,.ts --format json benchmarks/js_mcp_corpus/<case_id>
```

实机运行自动化评测脚本的终端逐用例输出记录：

```text
$ python -u benchmarks/run_js_mcp_benchmark.py
[c01_express_helper_cmd_tp] exp=1 | YASA=1 (364.66ms) | Semgrep=1 (1639.85ms) | ESLint=1 (262.23ms)
[c02_express_closure_fs_tp] exp=1 | YASA=1 (359.43ms) | Semgrep=0 (1655.81ms) | ESLint=1 (257.29ms)
[c03_express_destructured_ssrf_tp] exp=1 | YASA=1 (366.67ms) | Semgrep=0 (1662.06ms) | ESLint=0 (263.13ms)
[c04_node_http_multimodule_cmd_tp] exp=1 | YASA=1 (357.84ms) | Semgrep=1 (1631.6ms) | ESLint=0 (260.65ms)
[c05_express_basename_fs_tn] exp=0 | YASA=1 (360.73ms) | Semgrep=1 (1650.21ms) | ESLint=1 (267.84ms)
[c06_express_const_cmd_tn] exp=0 | YASA=0 (355.59ms) | Semgrep=0 (1630.97ms) | ESLint=0 (261.98ms)
[c07_ts_esm_import_cmd_tp] exp=1 | YASA=1 (356.01ms) | Semgrep=1 (1643.98ms) | ESLint=1 (262.26ms)
[c08_ts_class_field_fs_tp] exp=1 | YASA=1 (355.27ms) | Semgrep=0 (1640.44ms) | ESLint=1 (269.31ms)
[c09_ts_async_service_ssrf_tp] exp=1 | YASA=1 (358.45ms) | Semgrep=0 (1642.81ms) | ESLint=0 (265.4ms)
[c10_ts_inheritance_override_cmd_tp] exp=1 | YASA=1 (363.51ms) | Semgrep=1 (1654.05ms) | ESLint=0 (271.76ms)
[c11_ts_allowlist_guard_cmd_tn] exp=0 | YASA=0 (344.06ms) | Semgrep=0 (1659.56ms) | ESLint=0 (262.08ms)
[c12_ts_typed_dto_unrelated_field_tn] exp=0 | YASA=0 (346.06ms) | Semgrep=0 (1635.85ms) | ESLint=1 (271.0ms)
[c13_mcp_tool_destructured_cmd_tp] exp=1 | YASA=1 (365.81ms) | Semgrep=0 (1668.1ms) | ESLint=1 (262.1ms)
[c14_mcp_oauth_redirect_exec_tp] exp=1 | YASA=1 (352.12ms) | Semgrep=0 (1632.39ms) | ESLint=0 (258.39ms)
[c15_mcp_proxy_multifile_ssrf_tp] exp=1 | YASA=1 (367.81ms) | Semgrep=0 (1642.4ms) | ESLint=0 (260.93ms)
[c16_mcp_lowlevel_schema_fs_tp] exp=1 | YASA=1 (361.97ms) | Semgrep=0 (1643.69ms) | ESLint=1 (259.2ms)
[c17_mcp_list_tools_const_tn] exp=0 | YASA=0 (344.09ms) | Semgrep=0 (1639.51ms) | ESLint=0 (261.9ms)
[c18_mcp_non_sdk_mock_tool_tn] exp=0 | YASA=0 (346.43ms) | Semgrep=0 (1654.56ms) | ESLint=1 (260.68ms)
[c19_promise_chain_cmd_tp] exp=1 | YASA=0 (350.69ms) | Semgrep=1 (1651.77ms) | ESLint=1 (263.17ms)
[c20_array_callback_fs_tp] exp=1 | YASA=0 (347.26ms) | Semgrep=0 (1645.84ms) | ESLint=1 (260.03ms)
[c21_hof_wrapper_ssrf_tp] exp=1 | YASA=1 (357.21ms) | Semgrep=0 (1642.43ms) | ESLint=0 (258.2ms)
[c22_active_branch_alias_cmd_tp] exp=1 | YASA=1 (355.27ms) | Semgrep=0 (1646.14ms) | ESLint=1 (260.07ms)
[c23_dead_branch_reassignment_tn] exp=0 | YASA=0 (347.64ms) | Semgrep=1 (1637.15ms) | ESLint=1 (261.11ms)
[c24_callback_sanitized_basename_tn] exp=0 | YASA=1 (370.86ms) | Semgrep=0 (1648.74ms) | ESLint=1 (259.6ms)
```

---

## 五、 量化对比总表与分场景明细表

### 5.1 总体核心指标对比总表（24 用例：16 TP + 8 TN）

| 评测工具 | TP | FP | TN | FN | 精确率 (Precision) | 召回率 (Recall) | F1 分数 | 误报率 (FPR) | 单用例均时 (ms) | 全量批扫耗时 (ms) | 批扫峰值内存 (MB) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **YASA `v0.3.3`** | **14** | **2** | **6** | **2** | **87.50%** | **87.50%** | **0.8750** | **25.00%** | 356.48 | 726.02 | 169.87 |
| **Semgrep OSS `v1.190.0`** | 5 | 2 | 6 | 11 | 71.43% | 31.25% | 0.4348 | 25.00% | 1,645.83 | 1,662.45 | 181.68 |
| **ESLint + `plugin-security`** | 9 | 5 | 3 | 7 | 64.29% | 56.25% | 0.6000 | 62.50% | **262.51** | **305.47** | **147.36** |

### 5.2 四大架构场景分类指标对比表

| 场景类别（每类 4 TP + 2 TN） | 工具名称 | TP / FP / TN / FN | Precision | Recall | F1 分数 | FPR |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Cat 1：Express / Node HTTP 跨函数与闭包** | **YASA** | **4 / 1 / 1 / 0** | **80.00%** | **100.00%** | **0.8889** | 50.00% |
| | Semgrep OSS | 2 / 1 / 1 / 2 | 66.67% | 50.00% | 0.5714 | 50.00% |
| | ESLint-Security | 2 / 1 / 1 / 2 | 66.67% | 50.00% | 0.5714 | 50.00% |
| **Cat 2：TypeScript 多文件 ESM 与类属性传播** | **YASA** | **4 / 0 / 2 / 0** | **100.00%** | **100.00%** | **1.0000** | **0.00%** |
| | Semgrep OSS | 2 / 0 / 2 / 2 | 100.00% | 50.00% | 0.6667 | 0.00% |
| | ESLint-Security | 2 / 1 / 1 / 2 | 66.67% | 50.00% | 0.5714 | 50.00% |
| **Cat 3：MCP Server 智能体工具链污点流** | **YASA** | **4 / 0 / 2 / 0** | **100.00%** | **100.00%** | **1.0000** | **0.00%** |
| | Semgrep OSS | 0 / 0 / 2 / 4 | 0.00% | 0.00% | 0.0000 | 0.00% |
| | ESLint-Security | 2 / 1 / 1 / 2 | 66.67% | 50.00% | 0.5714 | 50.00% |
| **Cat 4：分支敏感、Promise 链与高阶回调** | **YASA** | 2 / 1 / 1 / 2 | **66.67%** | 50.00% | 0.5714 | 50.00% |
| | Semgrep OSS | 1 / 1 / 1 / 3 | 50.00% | 25.00% | 0.3333 | 50.00% |
| | ESLint-Security | 3 / 2 / 0 / 1 | 60.00% | **75.00%** | **0.6667** | 100.00% |

### 5.3 24 用例逐项检出对比矩阵（`✅` = 正确判定，`❌ FN` = 漏报，`⚠️ FP` = 误报）

| 用例 ID | 类别 | 语言 | 风险域 | 真值 | YASA | Semgrep OSS | ESLint-Security |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `c01_express_helper_cmd_tp` | Cat 1 | JS | 命令执行 | TP | ✅ (TP) | ✅ (TP) | ✅ (TP) |
| `c02_express_closure_fs_tp` | Cat 1 | JS | 文件访问 | TP | ✅ (TP) | ❌ FN | ✅ (TP) |
| `c03_express_destructured_ssrf_tp` | Cat 1 | JS | 网络请求 | TP | ✅ (TP) | ❌ FN | ❌ FN |
| `c04_node_http_multimodule_cmd_tp` | Cat 1 | JS | 命令执行 | TP | ✅ (TP) | ✅ (TP) | ❌ FN |
| `c05_express_basename_fs_tn` | Cat 1 | JS | 文件访问 | TN | ⚠️ FP | ⚠️ FP | ⚠️ FP |
| `c06_express_const_cmd_tn` | Cat 1 | JS | 命令执行 | TN | ✅ (TN) | ✅ (TN) | ✅ (TN) |
| `c07_ts_esm_import_cmd_tp` | Cat 2 | TS | 命令执行 | TP | ✅ (TP) | ✅ (TP) | ✅ (TP) |
| `c08_ts_class_field_fs_tp` | Cat 2 | TS | 文件访问 | TP | ✅ (TP) | ❌ FN | ✅ (TP) |
| `c09_ts_async_service_ssrf_tp` | Cat 2 | TS | 网络请求 | TP | ✅ (TP) | ❌ FN | ❌ FN |
| `c10_ts_inheritance_override_cmd_tp` | Cat 2 | TS | 命令执行 | TP | ✅ (TP) | ✅ (TP) | ❌ FN |
| `c11_ts_allowlist_guard_cmd_tn` | Cat 2 | TS | 命令执行 | TN | ✅ (TN) | ✅ (TN) | ✅ (TN) |
| `c12_ts_typed_dto_unrelated_field_tn` | Cat 2 | TS | 文件访问 | TN | ✅ (TN) | ✅ (TN) | ⚠️ FP |
| `c13_mcp_tool_destructured_cmd_tp` | Cat 3 | TS | 命令执行 | TP | ✅ (TP) | ❌ FN | ✅ (TP) |
| `c14_mcp_oauth_redirect_exec_tp` | Cat 3 | TS | 命令执行 | TP | ✅ (TP) | ❌ FN | ❌ FN |
| `c15_mcp_proxy_multifile_ssrf_tp` | Cat 3 | TS | 网络请求 | TP | ✅ (TP) | ❌ FN | ❌ FN |
| `c16_mcp_lowlevel_schema_fs_tp` | Cat 3 | JS | 文件访问 | TP | ✅ (TP) | ❌ FN | ✅ (TP) |
| `c17_mcp_list_tools_const_tn` | Cat 3 | TS | 命令执行 | TN | ✅ (TN) | ✅ (TN) | ✅ (TN) |
| `c18_mcp_non_sdk_mock_tool_tn` | Cat 3 | TS | 文件访问 | TN | ✅ (TN) | ✅ (TN) | ⚠️ FP |
| `c19_promise_chain_cmd_tp` | Cat 4 | JS | 命令执行 | TP | ❌ FN | ✅ (TP) | ✅ (TP) |
| `c20_array_callback_fs_tp` | Cat 4 | JS | 文件访问 | TP | ❌ FN | ❌ FN | ✅ (TP) |
| `c21_hof_wrapper_ssrf_tp` | Cat 4 | TS | 网络请求 | TP | ✅ (TP) | ❌ FN | ❌ FN |
| `c22_active_branch_alias_cmd_tp` | Cat 4 | JS | 命令执行 | TP | ✅ (TP) | ❌ FN | ✅ (TP) |
| `c23_dead_branch_reassignment_tn` | Cat 4 | JS | 命令执行 | TN | ✅ (TN) | ⚠️ FP | ⚠️ FP |
| `c24_callback_sanitized_basename_tn` | Cat 4 | JS | 文件访问 | TN | ⚠️ FP | ✅ (TN) | ⚠️ FP |

---

## 六、 Mermaid 可视化对比图

### 6.1 准确性核心指标对比（Precision / Recall / F1 / FPR 百分比）

```mermaid
xychart-beta
    title "3-Tool Accuracy Metrics on 24-Case JS/TS & MCP Corpus (%)"
    x-axis ["Precision (%)", "Recall (%)", "F1 Score (%)", "False Positive Rate (%)"]
    y-axis "Percentage (%)" 0 --> 100
    bar [87.5, 87.5, 87.5, 25.0]
    bar [71.4, 31.3, 43.5, 25.0]
    bar [64.3, 56.3, 60.0, 62.5]
```

> 图例说明：三组柱状序列依次对应 **YASA `v0.3.3`**（F1 `87.5%`）、**Semgrep OSS `v1.190.0`**（F1 `43.5%`）与 **ESLint-Plugin-Security `v4.2.1`**（F1 `60.0%`，FPR 高达 `62.5%`）。

### 6.2 全量语料库批处理耗时与内存峰值对比

```mermaid
xychart-beta
    title "Whole-Corpus Batch Wall Time (ms) & Peak RSS Memory (MB)"
    x-axis ["YASA v0.3.3", "Semgrep OSS v1.190.0", "ESLint-Security v4.2.1"]
    y-axis "Measured Value (ms / MB)" 0 --> 1800
    bar [726.02, 1662.45, 305.47]
    bar [169.87, 181.68, 147.36]
```

> 图例说明：第一序列为 24 用例一次性批处理扫描总墙钟耗时（YASA `726.02 ms`，比 Semgrep OSS 快 **2.29 倍**）；第二序列为批处理进程常驻内存峰值（三者均稳定在 `147~182 MB` 轻量区间）。

---

## 七、 UAST 符号执行 vs AST 模式匹配：根因差异深度剖析

```mermaid
flowchart TD
    subgraph AST_Linter["ESLint-Plugin-Security (语法节点匹配)"]
        L1["检查 Sink 调用实参是否为字面量"] --> L2["无 Source 概念 / 无控制流: 遇到变量即告警 (高误报 62.5%)"]
    end
    subgraph Intra_Pattern["Semgrep OSS (单文件 AST 模式与局部流)"]
        S1["匹配单文件内置框架规则"] --> S2["跨文件 ESM 导入与新兴 MCP SDK 入口断链 (召回率 31.25%)"]
    end
    subgraph UAST_SymExec["YASA (跨模块 UAST 符号执行与闭包合成)"]
        Y1["模块级求值 + TS .js->.ts 导入消解 + MCP 证据门控"] --> Y2["追踪字段敏感对象属性、高阶包装器与可达分支重赋值 (F1 87.50%)"]
    end
```

### 7.1 YASA 显著领先的核心架构优势

1. **免编译跨文件与字段敏感对象追踪（Cat 2 F1 `1.0000`）**：
   - 在 `c07`、`c09`、`c15` 中，TypeScript 源码采用 `"NodeNext"` 规范书写 `import { ... } from './worker.js'`（磁盘仅有 `.ts` 文件）。YASA 在 `processModule` 阶段将 `.js` 导入自动回退绑定至同名 `.ts` 模块并穿透跨文件调用；在 `c08` 与 `c12` 中，YASA 为类实例与 DTO 维护独立属性符号表（`members`），因此在 `c12`（`env.userNote` 受污染而 `fs.readFileSync(env.configPath)` 读取静态字段）上实现零误报，而 ESLint 因 `env.configPath` 不是字面量字符串直接产生误报。
2. **MCP 智能体框架语义与证据门控（Cat 3 F1 `1.0000`）**：
   - Semgrep OSS 现有公开规则集完全缺乏 `@modelcontextprotocol/sdk` 的 `McpServer.tool`、`CallToolRequestSchema` 与 `OAuthClientProvider` 污点源建模，在 Cat 3 上召回率为 `0%`（`0/4`）。YASA 的 `McpTaintChecker` 通过 SDK 导入证据门控精准区分携带外部参数的 `CallToolRequestSchema`（`c16` 检出）与无参枚举 `ListToolsRequestSchema`（`c17` 零误报），并在无 SDK 导入的本地同名 `localToolbar.tool`（`c18`）上保持静默。
3. **控制流与变量重赋值敏感性（`c22` vs `c23`）**：
   - 在 `c23` 中，受污染变量 `cmd` 位于不可达分支 `if (false)` 内，随后被常量 `'uptime'` 覆盖再进入 `child_process.exec(cmd)`。Semgrep OSS（命中语法型规则 `detect-child-process`）与 ESLint 均产生误报；而 YASA 符号解释器在求值 `if (false)` 时剪枝不可达分支，并在执行 `cmd = 'uptime'` 时用无污点常量符号覆盖原变量绑定，从而准确排除假阳性。

### 7.2 YASA 实测暴露的边界短板（2 例 FN 与 2 例 FP 根因）

秉持严谨的工程实测原则，本次评测同样定位出 YASA 在 JavaScript 原生异步链与组合路径净化上的两处真实短板：

1. **原生 `Promise.prototype.then` 与部分数组迭代回调模型缺口（`c19`、`c20` 漏报）**：
   - 在 `c19`（`Promise.resolve(req.query.taskCmd).then(...).then(...)`）与 `c20`（`[req.query.entryPath].forEach(...)`）中，当目标代码未显式引入外部库模型时，`Promise.resolve` 产出的内置符号在连续 `.then()` 链式回调以及数组字面量 `.forEach()` 回调中的实参绑定未能自动透传上游元素污点，导致回调形参退化为无污点符号。
2. **`SanitizerTag` 跨路径拼接 API 的抑制策略问题（`c05`、`c24` 误报）**：
   - 在 `c05` 与 `c24` 中，用户输入先经 `path.basename(...)` 净化，再传入 `path.join('/var/app/manuals', cleanName)` 拼出完整路径后读取文件。实测发现：一是 `path.join` 作为未建模外部调用在传播实参污点标签时未同步继承或短路已匹配的 `SAN_BASENAME` 净化标签；二是 `JsTaintChecker` 默认将携带污点轨迹的结果写出至 SARIF（仅附加 `matchedSanitizerTags` 元数据供审计参考），在自动化门禁按“SARIF 结果非空即阻断”统计时会表现为假阳性。

---

## 八、 适用场景选型推荐与对 YASA 的 4 条架构改进建议

### 8.1 三款工具适用场景推荐

- **ESLint + `eslint-plugin-security`**：适合作为 **IDE 实时编码提示**（305 ms 极速反馈），用于提醒开发者关注非常量 `fs` / `child_process` 调用，但不宜直接作为阻断式安全门禁（62.5% 高误报且完全盲视 SSRF 与高层 SDK 汇聚点）。
- **Semgrep OSS**：适合 **单文件特定编码规范与已知局部缺陷模式巡检**，但在重度使用跨模块封装与新兴 AI 框架（MCP / Agent SDK）的 TypeScript 工程中存在明显跨文件断链。
- **YASA**：适合 **CI/CD 阻断级安全门禁、多文件 TypeScript 微服务及 MCP 智能体供应链深度污点审计**，在保持亚秒级（24 用例批扫 `726 ms`、内存 `< 170 MB`）轻量开销的同时，提供跨模块、字段敏感与分支敏感的高精度 `codeFlows` 证据链。

### 8.2 对 `YASA-Engine` 的 4 条具体源码级改进建议

1. **在 `JavaScriptAnalyzer` 中补齐 `Promise` 链与 `Array.prototype` 内置高阶回调摘要**：
   建议在 `resource/callback-model/` 或 `src/engine/analyzer/javascript/common/` 中为 `Promise.resolve` / `Promise.prototype.then` 以及 `Array.prototype.{forEach,map,filter,reduce}` 建立原生回调值传递摘要（将容器元素的符号值与 `taint` 对象直接绑定至回调函数的第 0 号形参，并将 `then`/`map` 回调返回值重新封装为下一跳容器符号），即可直接消除 `c19` 与 `c20` 类异步/函数式漏报。
2. **增强 `SanitizerTag` 跨纯函数拼接透传与 CLI 硬抑制开关**：
   在 `SanitizerChecker` 与 `FuncCallTaintPassThrough` 中支持将 `SanitizerTag` 随 `path.join`、`path.resolve`、字符串模板拼接同步向返回值透传；同时在 CLI 与 `TaintOutputStrategy` 中新增 `--suppressSanitizedFindings`（默认开启或配置可选），对已完整命中 Sink 关联 `sanitizerIds` 的路径直接抑制告警输出或降级为 `note` 级别，解决 `c05` 与 `c24` 类路径净化误报。
3. **打通 Express / Node HTTP 路由入口自采集与统一默认规则包**：
   目前 `ExpressTaintChecker.prepareEntryPoints` 中仍保留 `// TODO: 根据 Express 框架，自动添加路由`，主要依赖 `JsTaintChecker` 的 `fullCallGraphFileEntryPoint` 兜底收集，有时会导致同一条污点链从文件顶层入口与函数入口重复报告（`finding_count: 2`）。建议参照 `McpTaintChecker` 完成 `app.get/post/use` 与 `router.*` 闭包精确自采集，并在 `TaintOutputStrategy` 中按 `(sinkLocation, sourceLocation)` 二元组强去重。
4. **面向高频微仓库批量扫描的 Node Worker 常驻模式**：
   对比单用例均时（`356.48 ms`）与 24 用例单次批扫总耗时（`726.02 ms`，折合单用例仅 `30.25 ms`）可见，单次 CLI 冷启动开销约占 `~325 ms`（主要为 V8 加载 `dist/` 与 UAST 解析器初始化）。建议在 `yasamcp` 或 CLI 中提供 `--batchManifest` / Daemon 常驻热扫描模式，可将大规模多仓审计吞吐量再提升 **10 倍以上**。
