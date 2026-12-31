# 【技术译文】向 GitHub Code Scanning 添加自定义 CodeQL 查询

> **译文元信息**
> - **原文标题**：Adding custom CodeQL queries to Code Scanning
> - **原文链接**：https://blog.github.com/security/adding-custom-codeql-queries-to-code-scanning/
> - **原文作者**：Sylwia Budzynska（GitHub Security Lab 安全研究员）
> - **发布日期**：2026-12-18
> - **译者**：`githuburger`
> - **对应社区任务**：[`antgroup/YASA-Engine` Issue #66](https://github.com/antgroup/YASA-Engine/issues/66)

---

## 程序分析与静态扫描双语术语对照表

| 英文术语 | 中文译名 | 核心语义与对应 YASA 架构概念 |
| :--- | :--- | :--- |
| **Code Scanning** | 代码扫描 | GitHub 原生持续静态安全分析流水线，消费 SARIF 报告并生成仓库安全告警 |
| **CodeQL Database** | CodeQL 代码事实数据库 | 将项目源码解析为关系型程序事实（AST、CFG、数据流图）的离线查询库；对应 YASA `--dataflowDb` 导出的离线数据流库与 UAST 符号快照 |
| **Query Suite** | 查询套件 | 按误报率与检查目标分级的内置规则集合（如 `default`、`security-extended`）；对应 YASA 的 `checkerPackIds`（检查器规则包） |
| **CodeQL Pack / QL Pack** | CodeQL 查询包 | 含 `qlpack.yml` 依赖清单、可版本化分发与复用的查询或模型目录 |
| **Dataflow / Taint Tracking** | 数据流与污点追踪 | 追踪不可信输入（Source）经语义传播抵达敏感操作（Sink）的静态分析技术；对应 YASA 基于 UAST 的跨函数符号解释与污点传播 |
| **CodeQL Model (Model-as-Data)** | CodeQL 库函数语义模型 | 针对第三方库声明的 Source、Sink 或流传播摘要模型；对应 YASA `RuleConfig` JSON 中的 `sources` / `sinks` / `sanitizers` 声明式配置 |
| **Build Mode (`none` / `autobuild` / `manual`)** | 构建模式（免构建 / 自动构建 / 手动构建） | CodeQL 提取编译型语言代码事实的方式；YASA 原生以免编译（No-Build）UAST 解析为核心设计 |
| **SARIF (Static Analysis Results Interchange Format)** | 静态分析结果交换格式 | OASIS 标准 JSON 报告格式；CodeQL 与 YASA 均默认产出包含 `codeFlows` 的 SARIF 2.1.0 报告 |
| **Workflow Dependency Lockfile** | 工作流依赖锁文件 | 将 GitHub Actions 依赖锁定至具体提交 SHA 以防范供应链篡改的机制 |

---

## 正文译文

CodeQL 是一款用于发现代码漏洞的静态代码分析工具，已原生内置于 GitHub 的 [Code Scanning（代码扫描）](https://docs.github.com/en/code-security/concepts/code-scanning/code-scanning) 功能中。在大多数场景下，默认设置已经足够满足需求；但在另一些场景下——例如当你希望捕获特定于自身代码库的缺陷类别时——配置并引入自定义 CodeQL 查询会带来显著收益。

CodeQL 发现漏洞的工作原理是：获取项目的源代码，将其解析为一个记录源代码各类程序事实的数据库——即 **CodeQL 数据库（CodeQL database）**——随后运行专门编写的 CodeQL 查询，从而识别代码中的脆弱模式。GitHub 上开源仓库的维护者可以免费启用 [基于 CodeQL 的代码扫描（Code Scanning with CodeQL）](https://docs.github.com/code-security/concepts/code-scanning/codeql/codeql-code-scanning)，以检测项目中的安全漏洞。

Code Scanning 会启动一个 GitHub Actions 工作流，针对多种漏洞类型运行 CodeQL 分析，并将分析结果上传至仓库的 **Code Scanning** 标签页中。

你可以通过以下三种方式之一配置基于 CodeQL 的代码扫描：

- **[默认设置（Default setup）](https://docs.github.com/code-security/how-tos/find-and-fix-code-vulnerabilities/configure-code-scanning/configure-code-scanning)**：自动选择待分析的语言、待运行的查询套件（query suite）以及触发扫描的事件。
- **[高级设置（Advanced setup）](https://docs.github.com/code-security/how-tos/find-and-fix-code-vulnerabilities/configure-code-scanning/configuring-advanced-setup-for-code-scanning#configuring-advanced-setup-for-code-scanning-with-codeql)**：向你的仓库中添加一个 CodeQL 工作流文件。由于 CodeQL 通过 Actions 工作流运行，你可以像定制任何普通 Actions 工作流一样对其进行按需定制，以最大程度契合项目需求——例如在每次 `push`、`pull_request` 或按定时计划（`schedule`）触发。
- **[在外部 CI 系统中运行](https://docs.github.com/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/use-with-existing-ci-system)**：直接调用 CodeQL CLI 执行分析，并将结果上传至 GitHub。

使用默认设置非常直观，只需点击几下即可启用。但如果你希望进一步释放 CodeQL 代码扫描的潜力，可以在高级设置中调整各项配置选项，并添加自定义 CodeQL 查询。在本文中，我们将一步步演示如何完成这一配置。

---

## 高级代码扫描设置（Advanced Code Scanning setup）

我们将以开源项目 [Exiv2/exiv2](https://github.com/Exiv2/exiv2) 和 [pypi/warehouse](https://github.com/pypi/warehouse) 中的代码扫描配置作为实例，帮助大家更直观地理解各项可选配置。

在 GitHub 上启用基于 CodeQL 的代码扫描时，界面会提供两个选项：[默认设置](https://docs.github.com/code-security/how-tos/find-and-fix-code-vulnerabilities/configure-code-scanning/configure-code-scanning) 与 [高级设置](https://docs.github.com/code-security/how-tos/find-and-fix-code-vulnerabilities/configure-code-scanning/configuring-advanced-setup-for-code-scanning)。如果选择高级设置，系统会自动为你生成一个针对当前仓库代码量身定制的 Actions 工作流文件；当然，你也可以手动编写并添加 Actions 工作流文件。从高层视角来看，该 Actions 工作流将依次执行以下步骤：

1. 使用 `actions/checkout` 检出代码。你可以在此处补充下载子模块（submodules）和安装依赖的步骤。
2. 使用 `github/codeql-action/init` 初始化 CodeQL 以准备分析。你可以在此处直接在工作流中填写 CodeQL 配置选项，或者引用一个独立的 YAML 配置文件（详见下文“CodeQL 配置”一节）。
3. （可选）使用 `github/codeql-action/autobuild` 构建代码；或者，你也可以提供手动构建步骤（详见下文“语言与构建模式选择”及“附加构建步骤（可选）”两节）。
4. 使用 `github/codeql-action/analyze` 执行 CodeQL 分析。

如果你需要回顾 Actions 工作流的运行机制与配置语法，可参考这份 [Actions 速查手册](https://github.github.io/actions-cheat-sheet/actions-cheat-sheet.html)。

### 工作流配置选项（Workflow configuration options）

你可以针对 Code Scanning 定制 Actions 工作流。以下是与代码扫描最相关的几项 Actions 配置项（其中部分要点在下文设有专门章节展开）：

- **触发条件选项（Trigger options）**：支持 `push`、`pull_request`、`schedule` 等事件，更多触发选项可查阅官方文档。
- **待扫描语言与构建模式**：生成工作流时会根据仓库中实际使用的编程语言自动填充。
- **安装附加依赖与子模块**：确保它们被纳入待分析代码范围。例如，`warehouse` 在工作流中专门配置了用于安装 Python 与相关依赖的 [初始化步骤](https://github.com/pypi/warehouse/blob/6571ef3b05031a00ec10140abdfac2b8b9e4ad66/.github/workflows/codeql-analysis.yml#L39-L53)。
- **使用 `paths-ignore` 过滤忽略的文件与路径**：避免针对这些文件产生告警。如果你对某门语言使用了 `manual`（手动）构建模式，请遵循下文“过滤无关目录中的扫描结果”一节中的准则。
- **当然还有 CodeQL 核心配置！** 我们将在独立的配置文件 `codeql-config.yml` 中完成设置，并在下文“CodeQL 配置”一节中逐一说明各配置项。

你可以参考 [exiv2](https://github.com/Exiv2/exiv2/blob/95e9f03b7ffb95083900a0e19c9bfbb64d4ca29e/.github/workflows/codeql-analysis.yml) 与 [warehouse](https://github.com/pypi/warehouse/blob/6571ef3b05031a00ec10140abdfac2b8b9e4ad66/.github/workflows/codeql-analysis.yml) 的 CodeQL 分析 Actions 工作流作为真实配置范本。

### 语言与构建模式选择（Language and build mode selection）

自动生成的 Actions 工作流中包含一个矩阵（matrix）配置段，用于声明待分析的语言及各自采用的构建模式。默认情况下，该工作流会在创建时将仓库内所有受 CodeQL 支持的语言列入矩阵。例如，若要让 CodeQL 同时扫描仓库中的 Actions 工作流文件、C/C++ 代码以及 Python 代码，矩阵配置如下：

```yaml
    strategy:
      fail-fast: false
      matrix:
        include:
        - language: actions
          build-mode: none
        - language: cpp
          build-mode: manual
        - language: python
          build-mode: none
```

在绝大多数情况下，你可以直接保留生成工作流矩阵中的 `language` 和 `build-mode` 默认选项。不过，对于部分编译型语言代码库，你可能需要使用 `autobuild` 模式（由 CodeQL 尝试自动推断构建步骤），或使用 `manual` 模式（在工作流后续步骤中显式列出精确的构建命令）。更多细节请参阅 [编译型语言构建模式文档](https://docs.github.com/code-security/how-tos/find-and-fix-code-vulnerabilities/manage-your-configuration/codeql-code-scanning-for-compiled-languages)。

---

## CodeQL 配置（CodeQL configuration）

在调用 `github/codeql-action/init` 的步骤中，我们可以配置需要额外运行的 CodeQL 查询套件或自定义查询。

### 查询选择（Query selection）

[GitHub 为每门语言提供了三套官方查询套件](https://docs.github.com/code-security/concepts/code-scanning/codeql/codeql-query-suites)：

- **默认查询套件（`default`）**：默认代码扫描设置（Default setup）所包含的套件，精选了误报率最低的高置信度查询。
- **`security-extended`**：包含默认套件中的全部查询，以及额外的安全相关查询（这些扩展查询可能具有相对更高的误报率）。
- **`security-and-quality`**：包含 `security-extended` 中的全部查询，并额外加入用于发现代码质量问题的查询。

你可以在官方文档中查阅每门语言各个查询套件所包含的具体查询列表，例如 [Python 内置查询套件列表](https://docs.github.com/code-security/reference/code-scanning/codeql/codeql-queries/python-built-in-queries)。

你还可以使用社区维护的其他查询套件或查询包（query packs），或者创建自己的查询包（详见下文“创建并向 Code Scanning 添加自定义 CodeQL 查询”一节）。以下是几个广受欢迎的开源示例：

- [GitHub Security Lab CodeQL 社区查询包（CodeQL Community Packs）](https://github.com/GitHubSecurityLab/CodeQL-Community-Packs)
- [Trail of Bits CodeQL 查询集](https://github.com/trailofbits/codeql-queries)

如果你只想使用默认查询套件，此处无需任何修改。若要启用诸如 `security-extended` 的套件，可在 `with:` 下配置 `queries: security-extended`。若要引入 [外部查询包（external query packs）](https://docs.github.com/en/code-security/reference/code-scanning/workflow-configuration-options#using-query-packs)，则使用 `packs: scope/pack` 语法。例如：

```yaml
- uses: github/codeql-action/init@v4
  with:
    languages: ${{ matrix.language }}
    build-mode: ${{ matrix.build-mode }}
    packs: githubsecuritylab/codeql-${{ matrix.language }}-queries
```

> **注意（Note）**
>
> 关于此处使用的 Action 版本（示例中为 `v4`）：我们推荐使用 [工作流依赖锁文件（workflow lockfiles）](https://docs.github.com/actions/concepts/security/workflow-dependency-lockfiles)。锁文件会将工作流所依赖的每一个 Action 锁定到具体的提交 SHA（commit SHA），从而确保实际运行的 Action 代码版本与你的预期严格一致。关于如何在仓库中启用工作流锁文件，可参考这份 [快速上手指南](https://hugovk.dev/blog/2026/lock-github-actions/)；或者，你也可以直接在工作流中将所用 Action 版本标签手动固定为其对应的 commit SHA。

### 独立的 CodeQL 配置文件（Separate CodeQL configuration file）

我们同样可以将查询配置抽离到独立的配置文件中——例如放在 `.github/codeql` 目录下的 `codeql-config.yml` 文件内（注：该文件可以任意命名并放置在任意路径下，此处的命名与目录结构仅是一种常见约定）。使用独立文件管理查询配置具有更好的可移植性；此外，你还可以配置同一份 `codeql-config.yml` 供 [同一组织下的多个仓库共享复用](https://docs.github.com/code-security/how-tos/find-and-fix-code-vulnerabilities/manage-your-configuration/edit-default-setup#customizing-default-setup-with-a-configuration-file)。

```yaml
    - name: Initialize CodeQL
      uses: github/codeql-action/init@v4
      with:
        languages: ${{ matrix.language }}
        build-mode: ${{ matrix.build-mode }}
        config-file: .github/codeql/codeql-config.yml
```

在我们的示例中，`codeql-config.yml` 被配置为同时运行 `security-extended` 查询套件以及位于 `.github/codeql-queries/cpp-queries` 目录下的所有自定义查询；同时通过查询过滤器（`query-filters`）排除了若干与当前项目无关的查询规则。

`.github/codeql/codeql-config.yml`（查询过滤器片段；完整配置见下文汇总段）：

```yaml
query-filters:
  - exclude:
      id:
        - cpp/openssl-heartbleed
        - cpp/cgi-xss
```

### 附加构建步骤（可选）（Additional build steps (optional)）

在大多数场景下，高级代码扫描设置可以直接使用 `build-mode: none`；但如果你的代码库依赖构建过程动态生成代码文件、且这些生成文件需要纳入 CodeQL 分析范围，则属于例外情况。对于大多数编译型语言，使用 [`none` 构建模式](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/manage-your-configuration/codeql-for-compiled-languages#use-none-build-mode-for-codeql) 或 `autobuild` 就已足够；但若遇到 CodeQL 构建报错，你可能需要显式补充代码库的构建步骤。例如，指定具体构建命令：

```yaml
    - name: Build (manual)
      if: matrix.build-mode == 'manual'
      shell: bash
      run: |
        spin build
```

请记住，如果你的代码库在构建前需要拉取子模块或安装依赖，既可以将相关命令写在此步骤内，也可以放在 `actions/checkout` 步骤之后执行。

### 过滤无关目录中的扫描结果（Filtering out results from irrelevant folders）

当 CodeQL 分析执行完毕后，会生成 [SARIF 格式](https://docs.github.com/code-security/concepts/code-scanning/sarif-files) 的告警结果文件。

对于解释型语言以及无需自定义构建步骤的编译型语言，我们可以通过在自定义配置文件中添加 [`paths-ignore` 来直接将无关目录排除在分析范围之外](https://docs.github.com/code-security/reference/code-scanning/workflow-configuration-options#specifying-directories-to-scan)。例如，[`warehouse` 排除了多个非核心目录](https://github.com/pypi/warehouse/blob/main/.github/codeql/codeql-config.yml#L1-L13)。

然而，如果我们使用了 `build-mode: manual`（手动构建模式），则不能依赖 `paths-ignore`，而应当在分析完成后通过独立的 `filter-sarif` Action 从结果中剔除无关目录的告警。使用 `filter-sarif` 可以将位于无关目录内的扫描结果从 SARIF 文件中移除。示例如下：

```yaml
    - name: Perform CodeQL Analysis
      uses: github/codeql-action/analyze@v4
      with:
        category: "/language:${{matrix.language}}"
        output: sarif-results
        upload: failure-only

    - name: Filter SARIF results
      if: matrix.language == 'cpp'
      uses: advanced-security/filter-sarif@v1
      with:
        patterns: |
          -dist/**
          -build/**
          -test/**
        input: sarif-results/cpp.sarif
        output: sarif-results/cpp.sarif

    - name: Upload SARIF
      uses: github/codeql-action/upload-sarif@v4
      with:
        sarif_file: sarif-results
```

在此示例中，我们将来自 `dist`、`build` 和 `test` 目录的告警结果全部过滤剔除。

---

## 创建并向 Code Scanning 添加自定义 CodeQL 查询（Creating and adding custom CodeQL queries to Code Scanning）

如果你希望捕获特定于自身代码库的程序缺陷或安全漏洞，可以为其专门编写一条 CodeQL 查询，并将其加入 Code Scanning 配置中，使每次运行 CodeQL 时都自动执行该查询。

另一种常见情况是：如果你的项目是一个供他人调用的基础库（library），它可能包含特有的污点源（sources）、汇聚点（sinks）或潜在的不安全调用方式（例如调用方未采用安全默认配置）。在这种情况下，你可以为这些 sources 与 sinks 创建 CodeQL 数据模型（models）或编写配套查询，让下游依赖该库的项目能够将其直接集成进各自的 Code Scanning 配置中。

创建并测试 CodeQL 查询或模型的最便捷方式是使用官方提供的 [VS Code CodeQL Starter Workspace（起始工作区）](https://github.com/github/vscode-codeql-starter)。

### 借助 Copilot 创建自定义 CodeQL 查询与模型（Create custom CodeQL queries and models with Copilot）

要判断自己的代码库适合编写哪些查询，既需要深入理解代码库架构与潜在安全风险，也需要掌握 CodeQL 查询语言。取决于项目是独立应用还是通用库，你可能希望编写针对项目高频缺陷模式的查询，或是编写用于检测下游不安全调用方式的 CodeQL 模型（例如当库允许较弱的默认配置时，帮助下游用户借助 CodeQL 自动发现风险）。

你可以通过提示词让 Copilot 为代码扫描配置构思并生成 CodeQL 查询与模型。[openapistack/openapi-backend](https://github.com/openapistack/openapi-backend) 的维护者 [anttiviljami](https://github.com/anttiviljami) 向 Copilot 输入了该代码库的威胁模型以及如下提示词：

```
Research are there insecure setups / uses / configurations of this library, that we could distribute a codeql query for
```

> （译注：提示词意为“研究该库是否存在不安全的初始化设置、调用方式或配置项，以便我们为其分发对应的 CodeQL 检测查询”。）

随后，Copilot 创建了包含查询与模型的 QL 查询包，专门用于检测该库被不安全调用的模式；`openapi-backend` 的下游用户只需在其高级代码扫描设置中引入这些查询包与模型即可获得防护。相关查询包已开源发布于 [openapistack/openapi-backend-codeql](https://github.com/openapistack/openapi-backend-codeql)。

### 在 VS Code CodeQL Starter 工作区中创建 QL 包（Create a QL pack in the VS Code CodeQL Starter workspace）

运行 CodeQL 查询需要依托 [CodeQL 包（CodeQL packs）](https://docs.github.com/code-security/tutorials/customize-code-scanning/creating-and-working-with-codeql-packs)——即包含 `qlpack.yml` 清单文件的目录，该文件记录了运行目录内查询所需的依赖信息，并用于对查询进行打包与版本化管理。

VS Code CodeQL Starter Workspace 已预置了各语言的示例 CodeQL 包，方便直接编写和调试查询；但如果你打算创建并分享自定义查询，则需要新建属于自己的 CodeQL 包。你可以通过 [`gh` CLI 的 CodeQL 扩展](https://github.com/github/gh-codeql/)、[手动安装的 CodeQL CLI](https://docs.github.com/code-security/how-tos/find-and-fix-code-vulnerabilities/scan-from-the-command-line/setting-up-the-codeql-cli)，或 VS Code CodeQL 插件内置的 CodeQL CLI 来完成初始化。

简而言之，首先初始化一个查询包：

```sh
codeql pack init my-repo/repo-codeql-queries-cpp
```

接着添加并安装其语言标准库依赖：

```sh
codeql pack add codeql/cpp-all
codeql pack install
```

上述命令会生成一个包含如下 `qlpack.yml` 内容的 QL 包：

```yaml
---
library: false
warnOnImplicitThis: false
name: my-repo/repo-codeql-queries-cpp
version: 1.0.0
dependencies:
  codeql/cpp-all: ^8.0.1
```

欲了解更多细节，请参阅这篇 [使用 CodeQL 包创建与共享 CodeQL 查询的深度指南](https://github.blog/security/vulnerability-research/sharing-security-expertise-through-codeql-packs-part-i/)。

### 编写 CodeQL 查询并上传至仓库（Write a CodeQL query and upload it to your repository）

[《CodeQL 从零到精通（第二部分）：CodeQL 入门》](https://blog.github.com/developer-skills/github/codeql-zero-to-hero-part-2-getting-started-with-codeql/) 更深入地介绍了 CodeQL 查询的编写方法。概括而言，核心工作流是：首先生成目标代码库的 CodeQL 数据库，在 VS Code CodeQL Starter Workspace 的查询包目录中编写查询并针对该数据库运行验证；随后，既可以将该查询包与查询文件直接提交至启用了高级代码扫描的仓库中，也可以将查询包发布出去并在 CodeQL 配置文件中远程引用。

在前文“独立的 CodeQL 配置文件”一节中，我们介绍过独立配置文件的用法，此处再次列出完整的 `.github/codeql/codeql-config.yml` 以便对照参考：

`.github/codeql/codeql-config.yml`

```yaml
name: "Advanced CodeQL config"

queries:
    - uses: security-extended
    - uses: ./.github/codeql-queries/cpp-queries
query-filters:
  - exclude:
      id:
        - cpp/openssl-heartbleed
        - cpp/cgi-xss
```

该配置直接引用了存放在同一仓库 `./.github/codeql-queries/cpp-queries` 目录下的本地查询。例如，`exiv2` 项目就是这样引用存放在其仓库 [`exiv2-cpp-queries` 目录](https://github.com/Exiv2/exiv2/tree/95e9f03b7ffb95083900a0e19c9bfbb64d4ca29e/.github/codeql-queries/exiv2-cpp-queries) 中的自定义查询的。

### 将查询发布为公共 QL 包供他人复用（Publish queries as a QL pack for others to use）

需要注意的是，如果你编写的查询仅计划在单个仓库内部使用，则完全无需发布 CodeQL 包——正如前文“独立的 CodeQL 配置文件”一节所述，查询文件可以直接存放在仓库目录中，并由 CodeQL Actions 工作流直接引用。若需跨仓库或面向社区分发，请参阅 [发布与使用 QL 包的官方文档](https://docs.github.com/code-security/how-tos/find-and-fix-code-vulnerabilities/scan-from-the-command-line/publish-and-use-packs)。

---

## 下一步（Next steps）

准备好高级代码扫描配置后，你可以 [在组织内大规模批量启用高级配置](https://docs.github.com/code-security/how-tos/secure-at-scale/configure-organization-security/configure-specific-tools/configuring-advanced-setup-for-code-scanning-with-codeql-at-scale)；如果你使用的是默认设置，同样支持 [在组织级规模化一键开启](https://docs.github.com/code-security/how-tos/secure-at-scale/configure-organization-security/configure-specific-tools/code-scanning-at-scale)。

如果你想从更多视角深入了解 CodeQL 与 Code Scanning，也推荐阅读 Trail of Bits 编写的这份 [CodeQL 实战指南](https://appsec.guide/docs/static-analysis/codeql/)。

---

## 译者技术评注：CodeQL 自定义规则体系与 YASA 引擎架构的对比启示

结合 `antgroup/YASA-Engine` 的跨语言静态分析架构，本文介绍的 CodeQL 工程化工作流在以下三个维度具有直接的参考与对照价值：

1. **构建模式 vs 免编译 UAST 抽象解释**：CodeQL 对编译型语言提供 `none` / `autobuild` / `manual` 三档模式，而对解释型及部分免构建场景提取关系型事实库；YASA 则通过 `@ant-yasa/uast-spec` 将 JS/TS、Python、Go、Java、PHP 统一映射为语言无关 UAST，在不依赖项目构建环境的条件下直接执行模块级符号求值与过程间抽象解释，更适合依赖复杂或配置残缺的现代云原生与 AI 智能体仓库。
2. **QL Pack + Model-as-Data vs YASA `Checker` + `RuleConfig` 双层扩展**：CodeQL 区分“面向库维护者的 Source/Sink 模型声明”与“面向复杂语义逻辑的 `.ql` 查询包”；这与 YASA 的双层扩展机制高度同构——在 YASA 中，常规第三方 API 的污点源、危险汇聚点与净化函数可通过声明式 `ruleConfigFile`（JSON）零代码扩展，而新兴框架（如 MCP Server、FastMCP、Gradio）的动态入口自采集与闭包合成则通过继承 `TaintChecker` 插件并在 `checker-pack-config.json` 中编排规则包来实现。
3. **SARIF 生态无缝接入 GitHub Code Scanning**：原文展示的 `advanced-security/filter-sarif` 与 `github/codeql-action/upload-sarif@v4` 流水线不仅适用于 CodeQL。由于 YASA 原生输出符合 OASIS 标准的 SARIF 2.1.0 报告（含完整跨函数 `codeFlows` 路径），任何项目均可直接在 GitHub Actions 中运行 YASA CLI 并通过 `upload-sarif` 将污点分析告警无缝集成至 GitHub Code Scanning 面板。
