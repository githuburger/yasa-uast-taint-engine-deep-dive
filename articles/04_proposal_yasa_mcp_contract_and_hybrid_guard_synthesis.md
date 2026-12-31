# 【面向 MCP 与多智能体工具链的跨组件 UAST 安全契约自动推导与 SARIF 守卫合成方案】

> **提案元信息**
> - **目标仓库**：[`antgroup/YASA-Engine`](https://github.com/antgroup/YASA-Engine)（关联核心模块：`src/checker/taint/`、`src/engine/analyzer/common/sarif.ts`、`yasamcp/src/yasa_mcp/`）
> - **对应社区任务**：[`antgroup/YASA-Engine` Issue #65](https://github.com/antgroup/YASA-Engine/issues/65)
> - **提案作者**：`githuburger`

---

## 一、 【想法主题】

**面向 MCP 与多智能体工具链的跨组件 UAST 安全契约自动推导与 SARIF 守卫合成方案（Cross-Component UAST Security Contract Inference & SARIF Boundary Guard Synthesis for MCP Toolchains）**

建议在 `YASA-Engine` 现有的多语言 UAST 符号执行管线与 `yasamcp` 服务层之上，新增 **静态工具能力与污点摘要导出器（Tool Capability & Taint Summary Exporter）** 与 **SARIF 边界守卫合成器（Boundary Guard Synthesizer）**，在免编译条件下对第三方 MCP Server 与智能体插件产出机器可校验的 `yasa-tool-contract.json` 安全契约及声明式防御修复补丁。

---

## 二、 详细描述

### 2.1 现有痛点与架构断层

随着 Model Context Protocol（MCP）与多智能体（Multi-Agent）架构普及，企业智能体在运行时往往动态挂载数十个跨语言（TypeScript/JavaScript、Python、Go）开发的第三方 MCP Server。当前静态安全审计在这一场景下面临三项核心断层：

1. **工具声明与真实代码行为失配（Schema-Implementation Drift）**：MCP 工具仅通过 JSON Schema 与自然语言 `description` 描述入参，未声明底层真实系统权限（如文件读写、外部网络请求或子进程调用）。宿主智能体在安装插件前缺乏静态准入依据。
2. **跨组件组合污点链断裂（Cross-Server Composition Blindness）**：单个 MCP Server 孤立扫描未必直接触发高危告警，但当工具 A（外部内容拉取）的输出经编排层流入工具 B（本地文件或命令执行）时，现有单仓分析器缺乏标准化的跨进程/跨语言工具污点摘要格式，无法实施零配置组合分析。
3. **重检出、轻闭环（Detection-Remediation Gap）**：现有 SARIF 2.1.0 报告虽能给出 `codeFlows`，但未结合 UAST 参数类型与缺失的 `Sanitizer` 类别自动合成可落地的边界守卫代码（如路径归一化校验、主机白名单断言、只读参数约束）。

### 2.2 核心方案概览

本方案在不破坏 YASA 四阶段流水线（`parseCode -> processModule -> startAnalyze -> symbolInterpret`）的前提下，将单次抽象解释产生的符号副作用与污点路径沉淀为两项标准化产物：

- **机器可校验安全契约 `yasa-tool-contract.json`**：枚举每个自动识别的 `@mcp.tool` / `server.tool` / `setRequestHandler` 入口点，静态推导其最小能力集（`FS_READ`、`FS_WRITE`、`NET_EGRESS`、`EXEC_SHELL`）、参数级 Source-to-Sink 传播摘要以及已生效/缺失的边界守卫。
- **SARIF `fixes` 边界守卫合成**：针对存在未净化污点路径的工具入口，依据 Sink 高层类别（命令执行、文件访问、网络请求三类高层风险域）在 SARIF 报告的 `results[].fixes` 字段中生成契合目标语言 AST 结构的防御校验模板。

```mermaid
flowchart LR
    A["多语言 MCP Server 源码 (.ts / .js / .py / .go)"] --> B["YASA UAST 解析与符号解释 (TaintChecker + CallGraph)"]
    B --> C["能力与摘要推导器 (ContractInferenceCollector)"]
    B --> D["边界守卫合成器 (BoundaryGuardSynthesizer)"]
    C --> E["yasa-tool-contract.json (最小权限清单 + 参数污点摘要)"]
    D --> F["增强型 SARIF 2.1.0 (codeFlows + fixes 守卫补丁)"]
    E --> G["CI/CD 与宿主 Agent 准入网关 (策略比对与越权阻断)"]
    E --> H["跨组件组合分析 (yasamcp 多工具链联合建模)"]
```

---

## 三、 预期价值

1. **填补 AI 工具供应链准入空白**：将 YASA 从“研发期单仓漏洞扫描器”延伸为“智能体插件上线与安装前的静态安全准入引擎”。宿主平台可直接在 CI/CD 或插件加载器中比对 `yasa-tool-contract.json` 与声明权限，自动阻断隐式携带 `EXEC_SHELL` 或未受限 `FS_WRITE` 能力的越权插件。
2. **实现零配置跨语言组合污点推理**：通过将单工具的 `ParamToSinkSummary` 与 `ReturnTaintSummary` 序列化为语言无关 JSON，YASA 与 `yasamcp` 在审计上层编排代码时无需重复联合编译所有下游插件源码，即可按需加载契约摘要完成跨服务污点拼接，显著降低多仓内存峰值。
3. **打通“发现—验证—加固”自愈闭环**：`yasamcp`（`yasamcp/src/yasa_mcp/server.py`）目前已向编码智能体暴露 `get_function`、`get_callgraph` 等代码检索工具；补充 `export_mcp_security_contract` 与 SARIF `fixes` 合成能力后，AI 编码助手可在检出缺失守卫时直接应用结构化防御补丁并二次调用 YASA 验证清零。

---

## 四、 实现思路

### 4.1 UAST 契约数据模型与核心接口设计

在 `src/checker/taint/common-kit/` 下新增 `tool-contract-exporter.ts`，复用各语言框架 Checker（如 `McpTaintChecker`、`FastMcpTaintChecker`）在 `triggerAtStartOfAnalyze` 阶段采集的 `EntryPoint` 列表，并在 `triggerAtFunctionCallBefore` / `triggerAtSymbolInterpretOfEntryPointAfter` 生命周期钩子中聚合每个工具入口的可达调用副作用：

```ts
export type CapabilityDomain = 'FS_READ' | 'FS_WRITE' | 'NET_EGRESS' | 'EXEC_SHELL'

export interface ParamPropagationSummary {
  paramName: string
  paramIndex: number
  sinkDomain: CapabilityDomain
  sinkSignature: string
  guardedBySanitizerIds: string[]
  requiresBoundaryGuard: boolean
}

export interface SynthesizedBoundaryGuard {
  guardKind: 'PATH_ROOT_CONFINEMENT' | 'HOST_ALLOWLIST_CHECK' | 'STATIC_ARG_ALLOWLIST'
  targetLanguage: 'javascript' | 'typescript' | 'python' | 'golang'
  insertionLine: number
  replacementSnippet: string
}

export interface McpToolEntryContract {
  toolName: string
  RegistrationApi: string
  filePath: string
  startLine: number
  inferredCapabilities: CapabilityDomain[]
  paramSummaries: ParamPropagationSummary[]
  synthesizedGuards: SynthesizedBoundaryGuard[]
}

export interface YasaToolSecurityContract {
  schemaVersion: '1.0.0'
  engineVersion: string
  projectFingerprint: string
  tools: McpToolEntryContract[]
}
```

输出契约示例（`yasa-tool-contract.json`）：

```json
{
  "schemaVersion": "1.0.0",
  "engineVersion": "0.3.3",
  "projectFingerprint": "<conceptual_placeholder>",
  "tools": [
    {
      "toolName": "read_workspace_doc",
      "RegistrationApi": "McpServer.registerTool",
      "filePath": "src/tools/docs.ts",
      "startLine": 18,
      "inferredCapabilities": ["FS_READ"],
      "paramSummaries": [
        {
          "paramName": "docPath",
          "paramIndex": 0,
          "sinkDomain": "FS_READ",
          "sinkSignature": "fs.readFileSync",
          "guardedBySanitizerIds": [],
          "requiresBoundaryGuard": true
        }
      ],
      "synthesizedGuards": [
        {
          "guardKind": "PATH_ROOT_CONFINEMENT",
          "targetLanguage": "typescript",
          "insertionLine": 19,
          "replacementSnippet": "const safePath = path.resolve(WORKSPACE_ROOT, path.basename(String(args.docPath)));"
        }
      ]
    }
  ]
}
```

### 4.2 关键子模块协同改造路径

1. **能力映射与污点摘要采集（`src/checker/taint/`）**：
   - 建立跨语言统一的能力域映射表，将现有 `RuleConfig` 中分散的 `FuncCallTaintSink`（如 `child_process.*` / `subprocess.*`、`fs.*` / `os.open`、`fetch` / `axios.*` / `httpx.*`）收敛归类至四大高层能力域。
   - 在符号解释单个 `EntryPoint` 期间，即使某次调用的参数为常量（不构成污点告警），只要从入口可达该 API，即记录对应的静态能力标签（如常量 `execSync('git --version')` 记为静态受限 `EXEC_SHELL`，无未受控参数流）；若存在未匹配 `SanitizerTag` 的污点实参，则标记 `requiresBoundaryGuard: true`。
2. **基于 UAST 位置的守卫模板合成（`src/engine/analyzer/common/sarif.ts`）**：
   - 利用 `EntryPoint.entryPointSymVal.ast.node.body.loc` 精确定位工具处理函数体首行位置。
   - 按 `sinkDomain` 与目标语言生成最小侵入式防御前置校验（文件访问类合成 `path.basename` + 根目录前缀断言；网络请求类合成 URL 解析与域名白名单校验；命令调用类合成枚举白名单映射与参数数组化调用），写入 SARIF 2.1.0 标准 `fixes[].artifactChanges`。
3. **`yasamcp` 服务接口与 CLI 标志扩展（`src/interface/starter.ts` & `yasamcp/src/yasa_mcp/server.py`）**：
   - 在 YASA CLI 新增 `--exportToolContract <path>` 选项，随单次扫描零额外解析开销写出契约文件。
   - 在 `yasamcp` 中新增 `@mcp.tool() async def get_tool_security_contract(project_path: str)`，复用 `<project>/.yasa/` 缓存目录向安全审计智能体与 CI 门禁提供即时契约查询。

### 4.3 分阶段落地路线图

| 阶段 | 里程碑目标 | 涉及核心模块与交付物 | 验收指标 |
| :--- | :--- | :--- | :--- |
| **Phase 1（契约导出原型）** | 支持 JS/TS 与 Python MCP/FastMCP 入口能力与污点摘要导出 | `src/checker/taint/common-kit/tool-contract-exporter.ts`、`--exportToolContract` CLI 参数 | 覆盖 `@modelcontextprotocol/sdk` 与 `fastmcp` 主流注册模式，单仓额外耗时增幅 < 5% |
| **Phase 2（SARIF 守卫合成）** | 为未净化路径生成三类高层风险域防御守卫并注入 SARIF `fixes` | `src/engine/analyzer/common/sarif.ts`、各语言守卫模板生成器 | 合成补丁通过语法解析校验，应用补丁后二次扫描对应未净化路径清零 |
| **Phase 3（跨组件组合与 `yasamcp` 集成）** | 支持消费外部 `yasa-tool-contract.json` 进行多工具组合推理并接入 `yasamcp` | `yasamcp/src/yasa_mcp/server.py`、跨契约 `FuncCallTaintSink` 动态加载器 | 支持免源码加载下游工具契约完成跨组件污点追踪，提供 CI Action 准入校验示例 |
