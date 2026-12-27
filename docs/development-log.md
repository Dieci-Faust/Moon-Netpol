# 开发日志

## 2026-12-27 · 联合示例的查询与输出配对

- 查询、双侧策略裁决和 INPUT 结果按原索引绑定。相同五元组若带有原查询未指定的接口或表序号，整批拒绝。未改变示例的四行输出。
- 按[示例中的手写预期](../examples/playgrounds/README.md#手写预期)固定 [expected.txt](../examples/playgrounds/expected.txt)。Windows 上 Wasm 和 JS 各通过 11 项示例测试，含重排、重复和不同追踪条件。用 Git Bash 执行 CI 的示例步骤，两端分别与预期逐字节一致。
- 在独立副本中分别错移查询、NetworkPolicy 裁决、INPUT 结果，另试漏打一行。四种情况下两端输出彼此仍相同，但与预期均不同。前三种错位也由 MoonBit 测试检出。

## 2026-12-27 · 联合示例的 Pod 地址配对

- [联合示例](../examples/playgrounds/)在整批查询中核对地址归属，源和目的两侧都要检查。按示例约定独立写出四项 TCP 五元组，避免生成和复核共用错误地址仍然通过测试。
- Windows 上 Wasm、JS 各 9 项通过。临时把 web 改成 batch 的地址后，两端都退出 1 且无部分裁决。另将 web 改为未占用的 `192.0.2.99`，两端的五元组测试均检出错误。根库与注册表版本未变。

## 2026-12-27 · Playgrounds 公开接口试接

核对 [Playgrounds 主分支快照](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/commit/2cd2077eb0d8f94b45b85edcd727de1a4018bca0)、[v0.9.0 引擎说明](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/blob/v0.9.0/bridges/vscode/MOONCAKES.md)与 Mooncakes 索引。选择支持自定义合成查询的 `fwcheck_vscode/engine`。在[独立示例](https://github.com/Dieci-Faust/Moon-Netpol/tree/main/examples/playgrounds)中同时调用正式版 `moon_netpol@0.1.0` 与 `fwcheck_vscode@0.1.0`，共用注册表的 `moon_fwcheck@0.3.0`。没有修改 Playgrounds、扩展或主仓。

- 先写四项预期，使用显式 Pod 地址表和固定合成规则。按顺序核对五元组和返回数量，分别展示 `evaluate_many` 的双侧证据与 `trace_batch` 的最终结果和停止行。`preview` 复核两项 INPUT 新增放行，其中 batch 的出站仍被 NetworkPolicy 拒绝。两种不同层次的判定不能相互替代。
- 交叉评审后，补充显式默认放行与规则拒绝的区别，保留缺失 COMMIT 和多项未知接口原因。独立验证另在临时副本核对 1–64 项批次及错误输入。优化评审发现打包清单写入标准错误流，修正 CI 后在 Windows Git Bash 执行新增步骤通过。
- 本机 Wasm、JS 各通过根模块 37 项测试和示例 7 项测试，四行 release 输出逐字节一致。复核 CLI、生成接口和根包 ZIP，33 个文件均在示例目录之外。示例只随源码仓库提供，核心依赖及发布版本未变。

## 2026-12-27 · 0.1.0 发布后的使用与维护文档

- 将 GitHub 仓库简介改为中文，确认与 README 首段、moon.mod 和 Mooncakes 页面一致。README 分开介绍 CLI 与库调用，补充双侧证据、退出码和输入边界。agent.md 将每次更新同步两份文档列为交叉评审和提交前检查项。
- 三方复核后，明确区分本地根模块和注册表依赖，补充方向规则省略、空列表、空规则和裸 `ports:` 的差异。用合成清单复测这几种写法，结果与说明一致。
- Windows 本机 Wasm、JS 各通过 37 项测试，复核 CLI 三项矩阵、单查及完整性诊断。在独立模块安装注册表 0.1.0，原样运行 README 两个代码块，两个后端均输出 true、false、0。没有改动代码或重发 Mooncakes 包。

## 2026-12-27 · M1.2 完成 · Mooncakes 0.1.0

从[发布提交 51e5b57](https://github.com/Dieci-Faust/Moon-Netpol/commit/51e5b579568016f571adb58e6877a1ec5fab4aac)导出干净副本，复测三个后端并逐文件核对打包内容。[Windows、Linux、macOS CI](https://github.com/Dieci-Faust/Moon-Netpol/actions/runs/52069796108)全通过。按授权执行 `moon publish`，服务器返回 200 OK。[Mooncakes 模块](https://mooncakes.io/docs/Dieci-Faust/moon_netpol)的索引版本为 0.1.0，中文简介、MIT 许可和 SHA-256 均与发布包一致。

```text
6dcf94c41d883c965ecddcabc409d787742082171b762aaa789381373817f872
```

- 在没有 moon.work 的新模块执行 `moon add Dieci-Faust/moon_netpol@0.1.0`，仅直接依赖本模块。依赖树中 Moon-Netpol 与三项传递依赖均来自 registry，下载的 33 个文件逐个与发布包一致。
- 从下载包的 README 提取示例，Wasm、JS、Windows Native 均输出 true、false、0。三个后端各通过 3 项消费者测试，覆盖结构化与 YAML、单查与批量、只读证据及三类错误。Windows 上 `moon new` 未能创建模板 README 符号链接，不影响生成代码与运行。
- Playgrounds 最小消费者的临时副本使用注册表依赖，测试套件在 Wasm、JS 各 10/10，其中 2 项分别调用 Moon-Netpol 单查和批量接口。仅在测试包中引入，未改动 Playgrounds 正式入口或 Moon-Fwcheck 仓库。没有创建 GitHub Release。

## 2026-12-27 · M1.2 C · Mooncakes 0.1.0 发布前验收

保留单命名空间与显式方向，使用中文简介和 MIT 许可证。以当前暂存文件导出干净目录，确认三项依赖均来自注册表。Windows x64，moon 0.1.20261126、moonc v1.0.0-rc1+3c0520448、Node.js v26.13.0、MSVC 14.44。Wasm、JS、Native 各通过严格检查、release 构建、37/37 测试、三项矩阵、单查及未声明完整性时退出 4 的验证。原生 CLI 安装并查询成功。

三位智能体独立复核包体与文档引用、许可与依赖、实际压缩包下游调用。包内 33 个文件，包含测试和合成夹具，无缓存、构建产物或外部分析器。解压后双后端各 37/37，公开接口未改变。解压模块接入临时工作区，独立消费者在 Wasm、JS 各通过 3 项测试，README 示例均输出 true、false、0。复现说明已注明对照脚本随 GitHub 仓库提供。

`moon package --list --frozen` 通过。实测 `moon publish --dry-run --frozen` 在新建的解压目录中无法安装依赖，去掉该命令的 `--frozen` 后，三项依赖仍为指定的注册表版本，解压检查通过，服务器预检返回 202 Accepted。这个返回值仅代表预检，正式安装须另查注册表。

## 2026-12-27 · M1.2 B · 离线对照用例

先写[六组手算矩阵](comparison.md)，以相同清单分别核对 CLI 裁决。增加 MoonBit 回归，区分两个端口上的相反拒绝方向、目的端不匹配及各自的规则下标。三位智能体分别复核变体实际生效、上游离线参数与输出、预期和分侧证据。根据复核增加不同场景清单不得相同的断言，明确脚本只校验裁决。Windows 本机 Wasm、JS、Native 各 37/37。仅运行 Moon-Netpol 的 72 项全部符合手写预期。

本机没有 Go 工具链，访问 Go 下载站和代理超时。将固定版本的上游工具构建与对照独立放在 GitHub 的 Ubuntu 运行器，避免给正式模块和三平台常规 CI 添加依赖。对照结果由后续运行记录确认。

[首次运行](https://github.com/Dieci-Faust/Moon-Netpol/actions/runs/52069031443)成功编译参考工具，但 v1.4.4 的 `--fail` 在扫描无误时也会提前返回，第一项找不到 demo/web。此次未形成可比较裁决。查证上游源码后移除该选项并保持诊断开启。三方复核错误处理、运行成本和负向样例。临时参考程序在退出 0、裁决正确时输出警告，脚本仍拒绝该项。修订后本机重新通过 72 项手写预期。

`f3377fc` 的[独立外部对照](https://github.com/Dieci-Faust/Moon-Netpol/actions/runs/52069383779)通过，确认运行的模块版本为 v1.4.4，72 项均一致。该提交的[常规三平台 CI](https://github.com/Dieci-Faust/Moon-Netpol/actions/runs/52069383808)通过。

## 2026-12-27 · M1.2 A · 公共接口与校验成本

基线 `80732c2`。先补重名与错误优先级、标签前缀和名称边界回归，再合并一次插入检查重名、按首个斜杠划分标签键的改动。重复项只会写入即将丢弃的局部索引。保留统一的单查与批量路径，单独绕过缓存未见稳定收益。两份公开接口重新生成后无变化。

优化型智能体在同一台 Windows 机器依次运行基线和候选的仓内 release 基准。128 个 Pod、50 条策略、64 次查询，JS 逐项均值从 1.57 ms 降至 1.36 ms，批量从 48.52 µs 变为 50.75 µs。Wasm 逐项从 4.24 ms 变为 4.23 ms，批量从 145.02 µs 变为 147.21 µs。批量及 Wasm 的测量范围重叠，只在该 JS 逐项样本观察到明确改善。

审查型智能体核对重名、副作用和签名，独立验证型智能体在临时源码工作区用下游项目原样运行 README，Wasm 与 JS 均输出 true、false、0。三方复核暂存改动通过。Windows 本机 Wasm、JS、Native 各 36/36，通过格式检查和两端基准。正式注册表安装另验。

## 2026-12-27 · M1.1 独立审查与回归修复

以 `ee62f98` 为基线。三位子智能体分别审查核心与批量接口、YAML 清单、CLI 与 CI。先记录[预期](design.md#m11-审核回归)，在修复前复现 7 处断言失败，再分别复核暂存区的干净副本。没有扩展策略类型或增加依赖。

| 审查方向 | 复现与修复 |
|---|---|
| 判定与诊断 | 完整快照内显式空命名空间现在返回 INVALID。缺少完整性声明或 YAML 缺少命名空间仍为 INCOMPLETE。解析后编辑策略名，错误指向原文档的 metadata.name。结构化调用方的自定义位置仍保留。 |
| 清单解析 | YAML 库会把 `++443` 转成整数，现于类型转换前拒绝。原始 U+0085、U+2028、U+2029 可能让端口条件落入注释，现明确返回 UNSUPPORTED。检查非法原始字符，两轮解析统一剥离开头的单个 BOM。 |
| CLI 与 CI | 错误位置和原因内的换行及控制字符会被转义，避免生成貌似独立的裁决行。CI 验证退出码 2、3、4、单行诊断及第三个查询失败时不输出部分矩阵。 |

Windows x64 本机使用 moon 0.1.20261126、Node.js v26.13.0 和 MSVC 14.44。Wasm、JS、Windows Native 各通过严格检查、发布模式构建、34/34 项测试和 13 组 CLI 检查，三端输出一致。更新了本地原生 CLI。三位审查者复核均通过。核心审查另以独立的标签集合计算核对 96 份合成清单，Wasm、JS 各 288 次查询的两侧证据及裁决与预期一致。未运行集群或 CNI 测试。远程三平台记录见 [GitHub Actions](https://github.com/Dieci-Faust/Moon-Netpol/actions/workflows/ci.yml)。

## 2026-12-27 · M1.1 核心打磨

以 `d32b028` 为基线。保持单命名空间、显式方向、普通 Pod 与 TCP 数字端口的范围。保留原来的 `evaluate` 签名，CLI 的三格矩阵改用 `evaluate_many`。未新增外部依赖，Moon-Fwcheck 仍由 Mooncakes 的 0.3.0 根包提供。

### 复现、修复与兼容性

- 基线中，清空 batch 的出站证据能把既有 DENY 变为 ALLOW。现在选中策略、命中和未命中记录、批量结果均为只读数组。直接写入无法编译，编辑原快照不会影响旧裁决。依赖可变数组的下游需要先显式复制。
- 结构化入口中，隔离策略的标签值若多一个尾空格，原先会因选不中 batch 而意外放行。先在旧逻辑上复现测试失败，再让两条入口共用名称和标签校验。空名或非法名返回 INVALID，合法但查无对象返回 INCOMPLETE。批量错误携带查询下标或具体输入位置。
- 逐条记录对端、端口、两者同时不匹配，区分没有允许规则。两方向始终保留全部证据。按批校验、建立 Pod 索引并分别缓存出站与入站的选中策略，规则匹配随查询重新计算。只在当前调用内复用。
- 独立审核发现重复策略名错误位置曾指向 `spec.name`，已在 YAML 解码时按资源种类检测重名，改为指向 `metadata.name` 并关联首次出现位置。审核者从暂存区导出干净副本复测，未发现剩余阻塞。

### 验证

Windows x64、moon 0.1.20261126、moonc v1.0.0-rc1+3c0520448、Node.js v26.13.0、MSVC 14.44。Wasm、JS、Windows Native 分别通过严格检查、发布模式构建、28/28 测试和 10 组 CLI 检查。更新了本地原生 CLI。工作流中的双后端构建、测试与 CLI 断言在本机 Git Bash 通过。本轮未在 Linux、macOS 或远程 Actions 重跑，未实测 CNI。

- [矩阵回归](../matrix_test.mbt) 覆盖 8 种出站 × 8 种入站 × 4 个端口 × 2 种策略顺序共 512 组。每组核对手写预期、逐条证据及批量与单次结果。独立临时副本分别注入条件取或、首个命中即停、漏掉 65535、两侧取或、同向取交、误记未命中原因，Wasm 和 JS 均检出全部 6 种，恢复后重跑通过。
- 名称和标签检查改用 MoonBit 编译期模式匹配。独立临时副本对照 22,765 个字符串和 4 个谓词，Wasm 和 JS 都与原检查一致。覆盖空串、分隔符、Unicode、控制字符及长度边界。
- 在 Playgrounds 的 minimal-consumer 临时副本中验证原有单查与新增批量接口，example 包 Wasm、JS 各 7/7。采用临时工作区，尚未走 Mooncakes 正式下游验收。未改 Playgrounds 或主仓。

### 性能与代价

运行 [仓内基准](../evaluate_bench_test.mbt) 的 `moon bench . --target js --release` 和 `moon bench . --target wasm --release`。合成 128 个 Pod、50 条策略，64 个查询涉及 8 个源、多个目的与 TCP 443/80。计时前逐项核对同版结果，共 29 允许、35 拒绝。下表是本机每轮处理同一组 64 项的平均时间，不含 YAML、文件读取或输出。

| 后端 | 新版逐项调用 64 次 | 新版批量调用 1 次 |
|---|---:|---:|
| Wasm | 3.95 ms | 140.92 µs |
| JS | 1.53 ms | 45.79 µs |

另用临时 JS 发布构建对照旧版。每轮执行上述 64 个查询 500 遍，预热 2 轮后取 7 轮中位数，计入裁决、双侧许可和选中数的加权校验。基线逐项 350 ms，新版逐项 753 ms，新版批量 23 ms，三路单批校验和均为 34034。新增全量校验和逐规则证据使逐项调用更慢。3 个 Pod、3 条策略的 8 查询样本重复 8000 遍，旧版逐项 33 ms 和新版批量 32 ms 的计时范围重叠。批量收益取决于工作量与复用程度。

## 2026-12-27 · GitHub 公开仓库与 MIT 许可

按项目所有者要求，以 [Dieci-Faust/Moon-Netpol](https://github.com/Dieci-Faust/Moon-Netpol) 为独立仓库，默认分支为 `main`。在根目录添加 MIT 许可证，同步 moon.mod 的仓库地址和许可标识，补充 README 克隆步骤。第三方依赖保留原许可。此次仅公开源代码，不创建发行版或发布 Mooncakes 包。远端测试记录见 [GitHub Actions](https://github.com/Dieci-Faust/Moon-Netpol/actions/workflows/ci.yml)。

## 2026-12-27 · M1 单命名空间首轮

### 起点和依赖证据

在空目录初始化本地 main 分支。按顺序阅读启动包的 START-HERE.md、[生态约定](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/647faa3f88667149d45aecb4e528a66965894641/docs/ecosystem.md) 和 [v0.3.0 公开接口](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/00229a37fce219b64696ff517eae9aab92919b41/pkg.generated.mbti)。核对 Kubernetes 概念、v1.34.0 API、校验与默认值，审查两个开源分析器并对比 YAML 解析包。依据与取舍见 [设计文档](design.md)。

在附件独立的 `probe/` 原样执行以下命令。该模块保留在附件中，新仓运行无需它。

| 命令 | Windows 实测 |
|---|---|
| `moon tree --json` | scratch/fwcheck_probe → Dieci-Faust/moon_fwcheck 0.3.0，source.kind 为 registry |
| `moon check --target wasm --deny-warn` | 通过 |
| `moon test --target wasm` | 1/1，含双栈 CIDR、PortSet、MatchSpace 的 TCP/UDP 匹配 |
| `moon test --target js` | 1/1，同一组断言 |

独立模块中执行 `moon add Dieci-Faust/moon_fwcheck@0.3.0`。注册表根包的接口与附件忽略行尾差异后一致。再次检查依赖树，另外两项为 moonbit-community/yaml 0.0.10、moonbitlang/x 0.5.10，三项均来自 registry。无本地替换、上游 internal 导入或配套仓依赖。清单原样复制，SHA-256 为 `3577956590378bf86d83309e4bd25a3dcdbb677dfb4e0462fe7cf8828e2767d7`。

### 实现和独立审核

- 先手写三项查询和移除隔离、交换顺序两种变体，随后实现根包并通过 5 项结构化测试，再接 YAML、CLI 和清单回归。逻辑与测试均用 MoonBit。
- 提交前由独立子智能体审核。实测发现 YAML 包会把原始 NUL 当文件末尾，可能漏读最后一条出站隔离策略。空映射键可能被丢弃，令选择器意外全选。未加引号的 Null 和 NULL 存在歧义。
- 在解析前检查控制字符，在 YAML 事件层区分映射键和值，拒绝空键和歧义标量，保留合法空标签值。补标签校验、两条同时命中和错误定位测试。复核者在重建后的 Wasm、JS 各做 11 组检查，相关问题均已修复。
- 按 [v1.34.0 policyTypes 校验](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/apis/networking/validation/validation.go#L177-L188) 处理最多两个方向项，重复方向只算一次。独立复核者另验两端重复方向、超长列表和提交范围，未发现首轮阻塞。

### 复现与证据边界

Windows x64，moon 0.1.20261126，moonc v1.0.0-rc1+3c0520448，Node.js v26.13.0。用仅导出暂存文件的独立目录复建，未复制 .mooncakes 或构建目录，使用本机 Mooncakes 注册表缓存。执行方式见 [README](../README.md)。

| 项目 | 本机结果 |
|---|---|
| Wasm | 严格检查、发布模式构建通过，16/16 测试通过，冻结依赖运行三项矩阵符合预期 |
| JS | 严格检查、发布模式构建通过，16/16 测试通过，冻结依赖运行三项矩阵符合预期 |
| Windows Native | 初次安装时找不到 C 编译器。仅在当前进程启用本机 MSVC 14.44 后本地安装成功，原生测试 16/16，执行 netpol.exe 验证查询 |
| CLI | 三个后端各通过 6 组检查，覆盖非法端口、命名端口、缺少完整性声明、对象缺失、确定拒绝及改为允许。校验退出码和原因，异常时无裁决 |
| CI | 配置 Ubuntu、Windows、macOS 与 Node 24。验证工作流 YAML、安装脚本语法，在 Windows Git Bash 执行依赖、格式、双后端检查/构建/测试、接口差异及 CLI 断言通过 |

跨后端使用相同求值逻辑。未运行远程 Actions、Linux 或 macOS，未运行 Cyclonus 或 netpol-analyzer，未接触集群或实测 CNI。没有修改 Moon-Fwcheck、配置远程仓、推送、打标签或发布。模块版本 0.1.0 为本地开发值。
