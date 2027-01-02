# Moon-Netpol 维护与交接

**2027-01-02 UTC · 总负责人 · 联合发行。** [主仓 v0.5.0](https://github.com/Dieci-Faust/Moon-Fwcheck/releases/tag/v0.5.0) 已通过[三平台和 Pages](https://github.com/Dieci-Faust/Moon-Fwcheck/actions/runs/53281108473)。本人在无工作区覆盖的空项目确认来自 Mooncakes，596 件与提交归档一致，Wasm 和 JS 的 SSH 收回数均为 255、128、0。0.3.0 直接依赖该版。补验历史 0.2.0 的单空间示例，保留两份旧版及使用本版的跨空间与双版示例。本仓提交、复建、托管 CI 和上架后实装结果随发行另记在本机 `_build/release050-20270102/handoff.md`。

## 下一位 AI 从这里开始

**2027-01-02 UTC · R15.5 发行前文档。** [README](README.md#安装库并运行示例)按 Netpol 0.3.0 写明上架后的安装与比较用法。[消费者检查](.github/scripts/check-consumer.py)按模块版本校验安装命令和主包版本。离线版本正反例、示例与原演练包比对通过。见[开发日志](docs/development-log.md)及本机 `_build/release050-20270102/docs/handoff.md`。

总负责人先核对主包 0.5.0 的正式指纹和无覆盖安装，再用正式依赖复建、重打包和复跑消费者，按同一提交验两套 CI。Netpol 0.3.0 上架后按[第 5 步](#发布与复验)复验。本次未执行这些步骤。

### R15.5 前期记录

**2027-01-02 UTC · R15.5 总负责人联调。** 首轮隔离索引演练使用本地归档，确认 Netpol 0.3.0 解析至 Fwcheck 0.5.0，Wasm 和 JS 各 109 项通过。总验收记录见本机 `_build/r155-20270102/handoff.md`。当时未提交、推送或发布，安装入口仍为 0.2.0。

**2027-01-02（UTC） · R15.5 本地候选。** 暂停 R16。先读[联合发行准备](ROADMAP.md#r155-联合发行准备)、[候选验收](docs/design.md#030-候选验收)及[最新日志](docs/development-log.md)。根模块升为 `moon_netpol@0.3.0`，仅使用 `moon_fwcheck@0.5.0` 公开根包。主包 0.3.0 约束适用于历史版本和独立样例。保留 0.1.0、0.2.0 的注册表消费者、独立样例和历史证据。

- 本轮结果来自仓外 `moon work init fw net` 和实际种子 ZIP。三端六组各 109/109，根模块四份接口无差异，68 个包成员与源码一致。局部联调脚本和原始记录见 `_build/r155-20270102/net155/handoff.md`，正式 CI 不接受本地主包覆盖。

**2027-01-01（UTC） · M3.1 独立 CI 补验。** [三平台 CI](.github/workflows/ci.yml)新增 [ipBlock 样例检查](examples/ipblock/README.md#持续集成)。根测试不运行这个模块。Windows 本地用 RC1、Node 24 和 Git Bash 执行了实际步骤，Wasm、JS 各 9/9，输出与九行手写预期逐字节一致。新增步骤未在托管环境运行。后续核对主工作流中该步骤与根包排除检查。独立离线对照工作流的路径过滤未变。详见[最新日志](docs/development-log.md)。

**2027-01-01（UTC） · 第七轮 M3.1 本地完成。** 起始 main 干净，HEAD 和 `checkpoint-2027-01-01-r6` 解引用均为 `af6d038f5a1d9b4b1aaea85da60ded3cd1984ed0`。本轮仅在本仓工作树中交付，未暂存、提交或发布。先看[第七轮](ROADMAP.md#第七轮)、[手算与反例](docs/design.md#m31-对端地址条件)、[专项交接](examples/ipblock/README.md)及[开发日志](docs/development-log.md)。保留 `_build/r7-e6741b4d/` 的基线、原始输出、失败记录和候选件，以及全部历史构建。

- 从源码根执行 `moon -C examples/ipblock run . --target wasm`。独立模块仅依赖注册表的 `moon_fwcheck@0.3.0` 公开根包。[输入](examples/ipblock/model.mbt)、[判断](examples/ipblock/ipblock.mbt)、[合成样例](examples/ipblock/main.mbt)和[回归](examples/ipblock/ipblock_wbtest.mbt)均在本目录。根测试不会执行它。[排除规则](examples/.moonignore)必须同时保护两个样例。根清单、CLI、已发布接口和计算上限保持原状。
- 先验父块和每个例外，再看入站所见源或出站所见目的。异族对端为 MISS，异族例外为 INVALID。缺观察值为 INCOMPLETE，不能用标签、反向地址或 /0 补齐。禁止外推 SNAT、DNAT、CNI 路径或最终许可。后续生产接入需另行评审，不能把单个观察点扩展为整个快照的事实。
- 按[新副本复跑](examples/ipblock/README.md#在新副本复跑)带入 10 份新增文件。Windows 上 RC1 三端调试和发布每组根测试 109/109、样例 9/9。按手写预期检查九行输出、每端 163 次生产进程回归、五份原接口及 68 个包成员。对照诊断时使用相同输入路径，在 Windows 跨目录启动 Native 程序时给出可执行文件绝对路径。未做托管 CI、其他操作系统、集群或留出集复验。

### 第六轮基线

**2027-01-01（UTC） · 第六轮总验收。** [复跑步骤](docs/m2-6-5.md#在新副本复跑)已改为仅在临时副本安装依赖、打包和核对消费者。使用同一份工作树的 86 个文件，带入两份新增文件。留存的 `_build/r6-dddfa16/` 是整改前记录，进程数以[最新日志](docs/development-log.md)为准。

**2027-01-01（UTC） · M2.6.5 第六轮本地完成。** main、HEAD 和注释标签 `checkpoint-2027-01-01-r5` 解引用均为 `4b1f2c722a1c8e54aa6311612e3cf6fb58f04c4f`。第五轮主线 53112483952、53112483944 据交接已通过。第六轮改动留在工作树，含新增的[定位测试](cmd/netpol/locate_wbtest.mbt)和[专项手册](docs/m2-6-5.md)。先看[本轮验收](ROADMAP.md#第六轮)、[六行报告](README.md#定位一条连接)和[开发日志](docs/development-log.md)。保留旧证据和历史构建，不自动提交、推送、打标签或发布。注册表 0.2.0 无双版比较。

- [命令入口](cmd/netpol/main.mbt)只在 `FILE --complete --compare-all OTHER` 末尾接受一次 `--locate NS/POD NS/POD PORT`，与 `--summary-only` 互斥。三种输出都经过一次完整的 [`compare_all_tcp`](tcp_comparison.mbt)。[定位](cmd/netpol/tcp.mbt)检查两端身份，按源、目的、闭端点找唯一合并段。不要另算单点、替换代表、放宽预算或提前打印。
- 两版同时加 green/p，按[三空间示例](docs/m2-6-5.md#复现-green-的三空间样例)核对 west 的 442、443、444。定位显示 1,310,700 点、34 段、省略 33。442 在 1–442，实际代表 1。443 新增许可，444 仅变证据。反向 443 的代表仍是 1。保留默认、摘要和[指定查询](docs/m2-6-1.md)回归。
- 按[新副本命令](docs/m2-6-5.md#在新副本复跑)带入未跟踪文件，使用 RC1 和 Node 24。三端调试和发布各 109/109，每端 163 次进程调用，含计算上限与无效定位叠加的两项回归。原完整报告与六行定位分别验证了恰 4 MiB 和多 1 字节。68 个包成员及解包后的两种选项都要核对。两位独立复审者另验旧格式相同、超大出站证据、双侧反向变化与叠加错误。托管 CI 和其他系统尚未验证。

### 第五轮基线

**2027-01-01（UTC） · [第五轮提交前复验](docs/m2-6-4.md#提交前复验)。** 四仓交叉审查后，Windows 上使用 CI 指定的 RC1 与 Node 24 在新副本复跑。Wasm、JS 两种构建各 104 项通过，实际 CLI 各 91 次，候选包 66 个文件与解包调用通过。提交须包含第五轮手册。推送后按同一提交核对三平台和独立离线对照，保留注册表 0.2.0。

**2027-01-01（UTC） · M2.6.4 第五轮本地完成。** 接手时 main 与第四轮注释标签 `checkpoint-2027-01-01-r4` 均指向 `99dec35992c1a99d19c464f93100c78bd3162051`。该检查点还没有 `--summary-only`，请保留工作树新增文件。先读[专项验收](docs/m2-6-4.md)、[第五轮](ROADMAP.md#第五轮)与[开发日志](docs/development-log.md)。本轮未提交、发布或操作远端。旧授权不延续。

- [参数入口](cmd/netpol/main.mbt)只在 `FILE --complete --compare-all OTHER` 末尾接受一次 `--summary-only`。两种模式共享完整的 [`compare_all_tcp`](tcp_comparison.mbt)，仅在[渲染](cmd/netpol/tcp.mbt)时跳过详情。四行摘要必须带 `mode=summary-only details=omitted omitted_ranges=N`，N 包含未变的合并区间。按所选格式逐行预留 CRLF，整批验证后才输出。禁止自动切换或提前打印。
- [新副本命令](docs/m2-6-4.md#在新副本复跑)包含未跟踪的文档。保留原件、包、构建和复验目录。用 CI 的 RC1、Node 24 和缓存的 registry 依赖。候选包须含 [green 测试](manifest/green_tcp_test.mbt)、[第四轮规模表](docs/m2-6-3.md)与[第五轮手册](docs/m2-6-4.md)。本地包仍标 0.2.0，注册表同号包不含比较入口。消费者在解包目录验证本地 CLI。
- Windows x64 本机 Wasm、JS、Native 调试和发布六组各 104/104。每端真实 CLI 91 次，含 16 份完整报告、23 份摘要。Wasm 和 JS 各检出 60/60 个变异。下一步可评估如何定位超长报告中的特定区间，保留完整求值和整批失败。本轮未测其他系统、真实集群、独立留出集，不扩展 ipBlock 或 CNI。

### 第四轮及更早的基线

- [原四 Pod 全域测试](manifest/all_tcp_test.mbt)与[指定查询反例](manifest/peer_variants_test.mbt)都保留。green/p 在新旧两份文件中都要存在。用手写来源表逐点核对三组各 1,310,700 项和 34 条有序区间。特别核对 west 的 green/p → blue/q 在 443 新增许可，其余端口从对端和端口都错变为只错端口。
- [预算测试](tcp_limits_wbtest.mbt)和[真实 CLI](.github/scripts/check-tcp-cli.py)分开复跑。40,000 条记录在 API 成功，默认 CLI 已触发 `tcp.output`，第五轮显式摘要可通过。2 Pod 用最后一条记录从恰好 4 MiB 变成多一字节，100 Pod 用名称增长复核剩 88 字节。超限只允许一行诊断。两种模式对代表、证据、区间超限和非法快照均须整批拒绝。

- [全端口入口](tcp_comparison.mbt)与 [CLI](cmd/netpol/tcp.mbt) 按旧版 Pod 顺序输出闭区间。复核[分段与规则索引](tcp_plan.mbt)时保持按版本和方向独立选择，区间只能在同一对内按两版完整证据相等合并。保留[计算、证据、记录和字节预算](docs/design.md#m262-全部有向对与-tcp-目的端口)。
- `FILE --complete --compare-all OTHER` 对照 `cross.yaml` 和 `cross-west.yaml`，必须有 786,420 项、增撤各一。单看两版允许总数会漏掉变化。不要把 `cross-local.yaml` 当成 west，另验 [green 反例](manifest/peer_variants_test.mbt)与 `cross-split.yaml`。

- [根包比较](comparison.mbt)复用两个独立的 `ScopedBatch`，先全量验证再核对身份和有效标签，包括未查询对象。别复用另一版的端点或策略选择。分列两侧变化，只有许可和隔离都不变且证据不同时才标记 `evidence_only`。
- [CLI](cmd/netpol/main.mbt) 用 `FILE --complete --compare OTHER NS/POD NS/POD PORT ...`。按[两个夹具的 12 项命令](docs/m2-6-1.md#复现主样例)核对 443 上各允许 8 项，第 3 行收回、第 9 行新增。再核对批末错误和原有命令。
- 第四轮本机 Wasm、JS、Windows Native 调试和发布测试各 101/101。CLI 每端 11 份报告、14 次预算拒绝、4 次快照错误。第三轮 99/99 和逐点性能样本保留在[第三轮验收](docs/m2-6-2.md)。

**[Mooncakes 0.2.0](https://mooncakes.io/docs/Dieci-Faust/moon_netpol) 已发布并通过注册表安装复验。** 发布源码为 [1da9afb](https://github.com/Dieci-Faust/Moon-Netpol/commit/1da9afbffd9a45e6b4a19899bd7bebb631d7dc84)。M2.1–M2.5 已实现，外审 D1–D5 已处理。[议题 #2](https://github.com/Dieci-Faust/Moon-Netpol/issues/2) 五项验收已通过。保留 0.1.0 兼容基线，不重复发布 0.2.0。

1. **先定位版本。** 在本地运行下列只读命令，保留工作树中的改动。后续如有远程核验授权，再按提交核对 CI。

   ```sh
   git status -sb
   git log -3 --oneline
   git rev-parse HEAD
   git cat-file -t refs/tags/checkpoint-2027-01-01-r5
   git rev-parse 'refs/tags/checkpoint-2027-01-01-r5^{}'
   ```

2. **区分交付物。** 发布提交的[三平台 CI](https://github.com/Dieci-Faust/Moon-Netpol/actions/runs/52931641072)和[离线对照与变异](https://github.com/Dieci-Faust/Moon-Netpol/actions/runs/52931641104)均通过。Wasm、JS、Windows Native 各 79 项测试通过，外部对照 408 项一致，Wasm、JS 各检出 33 项变异。注册表包 46 个文件与发布提交逐项一致，校验值见[发布日志](docs/development-log.md)。不要混用 01d12ac 审阅源码 ZIP 的摘要。
3. **按授权范围操作。** 按[发布与复验](#发布与复验)核对注册表。已发布的版本只做重装复验。提交、推送、修改远端简介、发布、打标签和关闭议题均按当前用户授权执行，历史授权不自动延续到下一版本。

**每次更新项目都要同步更新 [README.md](README.md) 和 [agent.md](agent.md)。** 在本次变更中完成两份文档的修订，交叉评审和提交前都要核对。项目简介保持中文。

## 接手时先确认

- 兼容基线为 [Mooncakes 0.1.0](https://mooncakes.io/docs/Dieci-Faust/moon_netpol)，对应 M1.2。发布源码为 [`51e5b57`](https://github.com/Dieci-Faust/Moon-Netpol/commit/51e5b579568016f571adb58e6877a1ec5fab4aac)。仓库文档可以先于已发布包更新。版本、实测范围和校验值见[开发日志](docs/development-log.md)。
- [Playgrounds 联合示例](https://github.com/Dieci-Faust/Moon-Netpol/tree/main/examples/playgrounds)已接入注册表的 `fwcheck_vscode@0.1.0` 编辑器引擎。入口在本仓独立示例中，未修改 Playgrounds 或其 VS Code 扩展。M3.1 地址条件另有独立模块，两者互不依赖。
- 结合用户当前目标阅读 [README](README.md)、[设计与手写预期](docs/design.md)、[独立预期](docs/m2-oracle.md)、[路线图](ROADMAP.md)和[开发日志](docs/development-log.md)。区分仓库现状、已发布行为和计划功能。

## 每次变更同步哪些文档

| 文件 | 读者与更新内容 |
|---|---|
| [README.md](README.md) | 面向使用者。更新与本次工作相关的安装、示例、输出、接口、限制或验证结论。安装命令对应模块版本，发行前注明上架后使用，实装结论单独记录 |
| [agent.md](agent.md) | 面向接手者。同步当前阶段、实现入口、约束、检查方法和遗留事项。保留本节的每次更新要求 |
| [开发日志](docs/development-log.md)、[路线图](ROADMAP.md)、[设计文档](docs/design.md) | 分别同步实际修改与复验记录、阶段验收状态、语义约定和手写预期 |

核对 README 首段、[moon.mod](moon.mod) 的 `description` 和 [GitHub 仓库简介](https://github.com/Dieci-Faust/Moon-Netpol)，保持中文且含义一致。记录真实变化，避免只改日期或把开发日志整段复制到两份文档。发布新版后再核对 Mooncakes 页面。

## 实现入口与约束

M2 的 `LabelSelector.validate` 统一检查每项表达式。保留同键重复条件与空字符串。改动时检查 [独立模型](m2_model_test.mbt) 的手写成员集合及 [M2 基准](cluster_bench_wbtest.mbt) 的预期，不从实际结果构造答案。

| 位置 | 职责与回归用例 |
|---|---|
| [cluster.mbt](cluster.mbt)、[cluster_validation.mbt](cluster_validation.mbt)、[cluster_policy.mbt](cluster_policy.mbt) | M2 增量模型、全量校验和按命名空间分桶的求值。回归见 [cluster_test.mbt](cluster_test.mbt)。保留 policy.mbt 的公共证据收集逻辑和旧式资源名 |
| [model.mbt](model.mbt)、[validation.mbt](validation.mbt) | 公开类型、快照与查询校验。检查[错误分类和定位](validation_test.mbt) |
| [policy.mbt](policy.mbt) | 单查、批量和双侧证据。核对[基础规则](policy_test.mbt)、[批量一致性](batch_test.mbt)与[组合矩阵](matrix_test.mbt) |
| [manifest/parse.mbt](manifest/parse.mbt)、[manifest/rules.mbt](manifest/rules.mbt)、[manifest/yaml.mbt](manifest/yaml.mbt) | YAML、策略转换与诊断。两条入口共用本仓 [internal/syntax](internal/syntax/labels.mbt)。保留[清单回归](manifest/manifest_test.mbt)中的防截断、空键和歧义值检查 |
| [cmd/netpol/main.mbt](cmd/netpol/main.mbt) | 仅处理参数、离线文件、输出与退出码。错误诊断保持单行，见 [CLI 测试](cmd/netpol/main_wbtest.mbt) |

- 核心算法、语义和关键测试使用 MoonBit。0.3.0 正式构建只通过 Mooncakes 的 `Dieci-Faust/moon_fwcheck@0.5.0` 公开根包复用能力。禁止导入上游 internal、路径替代、复制或修改主仓源码、依赖其他配套仓。上游能力缺口先记录最小签名、用例和兼容性。
- 旧入口限定单命名空间、空选择器或 `matchLabels`。两种入口都只分析不同普通 Pod、显式 `policyTypes`、TCP 数字端口。先校验整个快照，再校验查询。保留完整性声明，区分已知空标签和未知标签。`Invalid`、`Unsupported`、`Incomplete` 都要保留位置和原因，不能推断成确定裁决。
- 同方向取允许规则的并集，源出站与目的入站取交集。保留两侧所有选中策略及位置，每条规则恰有一次命中或未命中记录。结果与证据只读。批量缓存按 Pod 和方向划分，仅限本次调用。查询失败不返回部分结果。
- 仅使用附件或合成清单。不得读取主机规则或集群凭据，不连接或更改集群，不修改网络或主动发包。推送、打标签、发布及向外发送材料须有明确授权。

### M2 复查重点

- [第二轮外审](docs/development-log.md)针对较早的源码包。发布复验以 1da9afb 为准。两条 YAML 路径都要验证显式填写的策略和 Namespace 元数据。旧入口不要求提供 Namespace 标签，投影前仍需拒绝非法标签和冲突的名称标签。裸空扩展字段先报形状错误，保留旧 `matchExpressions: []` 的分类。
- 结构化查询先验证两个端点的语法再查找对象。`lookup_namespace` 只做查找，调用方要确保身份已校验。新增前导零标量时同时对照 YAML v2 与 MoonBit 的实际解析，保留 `0_b_1` 标签键和 `0x0x1bb` 端口的回归。单个实例不可替代数值形状检查。
- 打包检查对照源码目录核验许可证、CLI、五份夹具、文档、MoonBit 源码和生成接口是否齐全，逐项检查内容。增加包目录或更换示例清单时同步维护 `check-consumer.py` 的必需文件与目录列表。
- 在新副本根目录运行 `moon package --list --frozen`（仓内被忽略的副本按[第六轮步骤](docs/m2-6-5.md#在新副本复跑)指定隔离目标目录），再运行 `python -X utf8 .github/scripts/check-consumer.py`（Unix 可用 `python3`）。脚本提取 README 的三个 MoonBit 块和专项文档的比较示例。先分别核对注册表 0.1.0、0.2.0 的声明与调用，再只在临时目录显式写入 `moon.work`，验证解压后的本地包。区分同版本号下的 registry 与 local。新版本发布时复核 BASELINE、RELEASED、CANDIDATE 和安装命令。
- 覆盖率统计使用干净目录。若工作区内另有同一模块的解压副本及覆盖记录，`moon coverage analyze` 可能混入相同文件标识的其他记录。可在独立目录解压本次候选包，运行 `moon check` 后再采集，无需改动其他副本。
- `parse_cluster` 保存缺失的标签，`ClusterSnapshot.validate` 和所有求值入口拒绝不完整的快照。每个 Namespace 和 Pod 必须有已知标签，未查询对象也检查。按命名空间索引，缓存键含完整身份并分方向。在单次调用之外不保留。矩阵只预解析一次各端点，逐格仍重算对端和端口。
- 保留旧单空间夹具中省略 Namespace 标签的输入。它在旧入口有效，M2 矩阵必须拒绝。验证新模式请用 `fixtures/cross.yaml`，4 个 Pod 的有向矩阵每端口 12 格。最终独立审查与干净包结果见[开发日志](docs/development-log.md)。
- 旧 `parse` 先拒绝扩展再投影。不要绕过这个检查。对照 [M2 清单测试](manifest/cluster_test.mbt) 保留 `1__2`、`1e_2` 和 `4_43` 的回归。两条 CLI 路径都应在全部结果成功后才打印。
- [审计回归](manifest/audit_test.mbt)同时核对新旧入口。Guard 在事件层区分裸空节点、显式空值与引号字符串，按原始文档、映射键和列表下标恢复差异。只跳过空文档。不要将空值 peer 选择器转为 `{}`，不要把未知标签转为已知空集合。保留日期原串，依据见[设计文档](docs/design.md)。禁止大小写变体遮蔽所读的 metadata 字段或 Pod 的 hostNetwork，标签键仍区分大小写。
- [表达式枚举](m2_expressions_test.mbt)、[矩阵上界](matrix_limits_wbtest.mbt)与[全端口上限](tcp_limits_wbtest.mbt)随根模块测试执行。运行 `node .github/scripts/mutations.mjs` 在隔离副本验证 Wasm、JS 各 72 项变异，含 7 项[仅摘要回归](cmd/netpol/tcp_wbtest.mbt)与 12 项[定位回归](cmd/netpol/locate_wbtest.mbt)。只认指定测试的目标断言失败，编译错误、过滤不到测试或靶点消失均视为脚本失败。更改源码时同步检查靶点唯一性。
- 以 CI 的 `1.0.0-rc1+3c0520448` 复核格式及 `.mbti`。RC3 的 `moon check` 默认改写生成文件首行，复核发布源码时用 `moon check --no-mbti`，再逐项核对包文件。运行 `moon coverage analyze -- -f full_summary` 取覆盖点，`moon coverage analyze -- -f cobertura -o _build/coverage.xml` 取行覆盖率。保持 M1 和 M2 各自的基准口径，跟踪 M1 Wasm 耗时波动。

## Playgrounds 示例的边界

- `examples/playgrounds` 是独立调用方。它使用注册表的 `moon_netpol@0.1.0` 和 `fwcheck_vscode@0.1.0`，不使用本地根模块。只在示例中导入 `Dieci-Faust/fwcheck_vscode/engine`，根模块不得增加该依赖。保持 `examples/.moonignore` 排除示例与构建缓存。
- 用合成地址表配对查询。不同 Pod 的地址在同一批的源和目的两侧都必须唯一。维护[手写五元组预期](examples/playgrounds/main_wbtest.mbt)时不要调用地址映射函数生成答案，复测跨查询冲突、同一行冲突和无冲突的错误地址。对照 `evaluate_many`、`trace_batch` 和测试中的 `preview`，核对顺序、五元组、出入站差异和未裁决原因。不能把 INPUT 的放行变化推断为 NetworkPolicy 的变化。
- 每行用同一个 `Row` 绑定查询、NetworkPolicy 裁决和 INPUT 结果。核对返回接口、表序号与请求一致。用手写的[四行预期](examples/playgrounds/expected.txt)检查重排和重复项，两个后端的实际输出各自对照该文件。修改示例时按规则和清单推导预期，禁止从运行输出反填。
- 根目录测试不覆盖独立模块。分别执行 `moon -C examples/playgrounds test --target wasm --deny-warn` 和对应的 JS 命令，再按 [README](README.md#playgrounds-联合示例) 运行示例。核对两端输出、示例依赖来源及根包文件清单。

## 按小节开发与交叉评审

1. 先按规范手写预期和失败样例，再添加结构化测试与清单回归。不能用实现输出反填预期。
2. 在仓库根目录执行 `moon tree --json`，核对除本地根模块外的依赖均来自 `registry`，版本与 [moon.mod](moon.mod) 一致。索引缺失时先执行 `moon update`。首次构建先运行 `moon check` 安装依赖。
3. 执行 `moon fmt --check`，按 [README 的构建与验证](README.md#构建与验证)运行 Wasm、JS 的检查、构建和测试。改动 MoonBit 源码时先执行 `moon fmt`。用 `moon info --target js` 复核[根包](pkg.generated.mbti)与[清单包](manifest/pkg.generated.mbti)的公开接口，不手改生成文件。
4. 两个后端分别核对旧 CLI 三项矩阵、单查和省略 `--complete` 的失败样例。用 `fixtures/cross.yaml` 核对 12 格矩阵、同名 Pod、批量末项错误和单行诊断。再与 `fixtures/cross-local.yaml` 互换版本，检查双版增撤方向和原始证据。源码、脚本、夹具等变更已配置在 push 和 pull_request 触发[外部离线对照](docs/comparison.md)，单版四组分别为 72、192、96、48 项，双版七组正反向合计 400 个查询次，另对 9 份输入逐版复核 264 项。性能复验分别执行 `moon bench . --target js --release --frozen --no-parallelize` 和对应的 wasm 命令，记录样本与波动，包含[完整矩阵](matrix_bench_test.mbt)。
5. 核对上述五份文档。每个小节交给三位子智能体交叉评审。优化型评估成本与可维护性，审查型核对语义、接口与范围，独立验证型用干净副本或消费者复现。修复后复测并复核实际变更，再推进下一节。
6. 提交前执行以下检查。确认暂存区包含两份文档的相关更新，逐项核对命令、路径、承诺的输出和版本。排除构建产物、缓存、个人路径与凭据。

```sh
git diff --cached --name-only
git diff --cached -- README.md agent.md
git diff --cached --check
```

## 发布与复验

1. **确认发布对象。** 先用 `moon update` 核对注册表。0.2.0 已发布，复验该版本直接执行第 5 步。准备新版本时以获准的提交为起点，检查版本、[MIT 许可证](LICENSE)、依赖树与本地改动。
2. **核对简介与安装。** README 首段、`moon.mod` 的 description 和 GitHub 中文简介应一致说明跨命名空间能力。同步五份文档。保留 [check-consumer.py](.github/scripts/check-consumer.py) 的 `BASELINE = "0.1.0"` 用于旧版 API，安装命令单独对照模块版本。保留三段 MoonBit 示例及独立 Playgrounds 的旧版依赖。发布前不要声称新包已可安装。
3. **复验最终提交。** 在干净副本按上节执行检查、测试和 CLI 回归，有 C 工具链时补 Native 与本地安装。依次执行 `moon check`、`moon package --list --frozen`、`python -X utf8 .github/scripts/check-consumer.py`。按最终 SHA 核对两套 CI。仅改文档时[对照工作流](.github/workflows/compare.yml)可能不触发，可在获准的候选分支手动运行。
4. **预检与发布。** 获授权后在同一干净副本执行 `moon publish --dry-run`。moon 0.1.20261126 会新建解压目录，给 publish 加 `--frozen` 会阻止安装依赖。预检失败先修复复验。仅在明确获准正式发布且预检通过后执行 `moon publish`。
5. **从注册表验收。** 更新索引，核对版本、简介和包校验值。在没有 `moon.work` 的新模块中运行 `moon add Dieci-Faust/moon_netpol@0.3.0` 和 `moon tree --json`。确认直接与传递依赖均来自 registry，主包为 0.5.0。按 [README](README.md) 在 Wasm、JS 复验单空间输出 `true / false / 0`、双空间输出 `true / false / 12`、三类错误和两种比较。历史复验单独使用 `moon add Dieci-Faust/moon_netpol@0.2.0`，主包为 0.3.0，无双版比较。
