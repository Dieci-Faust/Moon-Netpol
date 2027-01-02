# Moon-Netpol

用 MoonBit 离线分析 Kubernetes NetworkPolicy，判断同一或不同命名空间的 Pod 之间是否允许 TCP 连接，并列出出站和入站策略的命中规则与未命中原因。

[Mooncakes](https://mooncakes.io/docs/Dieci-Faust/moon_netpol) · [三平台 CI](https://github.com/Dieci-Faust/Moon-Netpol/actions/workflows/ci.yml) · [MIT 许可](LICENSE)

**0.3.0** 依赖 `Dieci-Faust/moon_fwcheck@0.5.0`，可比较两份 NetworkPolicy 快照。既可[指定查询](#指定查询双版比较)，也可[比较全部 TCP 目的端口](#全部-tcp-目的端口比较)，再按需[只看统计](#只看统计)或[定位一条连接](#定位一条连接)。

**兼容旧版。** 保留 0.1.0 的单命名空间接口和 0.2.0 的跨命名空间分析（含 `namespaceSelector`、`matchExpressions`）、批量查询与有向矩阵。0.2.0 不含双版比较。

**源码中的独立样例**可[判断双栈 ipBlock 地址条件](#双栈-ipblock-离线样例)。根库、清单解析器及生产 CLI 的支持范围不变。

**使用前请确认快照完整。** 只有在提供相关 Pod 和所涉及命名空间的全部 NetworkPolicy 后，才能指定 `--complete` 或 `complete=true`。工具无法自行确认完整性。结果只说明策略是否允许发起连接，无法证明端口在监听、Service 转发正确或网络实际可达。

- 想分析 YAML 文件，先[运行命令行示例](#命令行示例)。
- 想在 MoonBit 项目中调用，直接[安装库并运行示例](#安装库并运行示例)。
- 想对照 NetworkPolicy 和 iptables 的结果，运行 [Playgrounds 联合示例](#playgrounds-联合示例)。
- 想确认清单能否分析，查看[支持范围](#支持范围)和[退出码](#退出码)。

## 跨命名空间分析

安装 [MoonBit](https://www.moonbitlang.com/download/) 后，进入包含[双命名空间清单](fixtures/cross.yaml)的 Moon-Netpol 模块根目录，首次使用先运行 `moon update`。以下单查、批量和矩阵命令适用于 0.2.0 和 0.3.0。

```sh
moon run cmd/netpol --target wasm -- fixtures/cross.yaml --complete red/p blue/q 443
moon run cmd/netpol --target wasm -- fixtures/cross.yaml --complete --batch red/p blue/q 443 blue/p blue/q 443 red/p blue/q 80
moon run cmd/netpol --target wasm -- fixtures/cross.yaml --complete --matrix 443
```

| 批量查询 | 出站 | 入站 | 结论 |
|---|---|---|---|
| red/p → blue/q 443 | red/gate 规则 0 命中 | blue/gate 规则 0 命中 | ALLOW |
| blue/p → blue/q 443 | 未隔离 | 对端所在空间不符合条件 | DENY |
| red/p → blue/q 80 | 端口不符 | 端口不符 | DENY |

`red/gate@doc[7].spec.egress matched=[0]` 指第 7 份文档中 red/gate 的第 1 条出站规则。策略只选择本空间的 Pod。两侧均给出全部选中策略的规则级证据。批量按三元组顺序返回，任一项失败只输出一行诊断。矩阵按清单中的源 Pod、目的 Pod 顺序列出所有不同身份的有向对，跳过自身。这里 4 个 Pod 共 12 行，443 端口有 8 项允许。少于两个 Pod 时无输出。矩阵会在内存中保留全部证据，行数为 n × (n − 1)，大型快照宜按需分批查。

使用 `ClusterSnapshot` 时，每个命名空间都要提供 Namespace 对象。显式声明全部相关 Pod 和每个空间的全部策略齐备，所有 Namespace 和 Pod 都要填写标签。`labels: {}` 表示已知为空，省略表示未知，会停止整批分析。Namespace 的 `kubernetes.io/metadata.name` 由名称补齐，显式值冲突会报错。

旧示例 `fixtures/policies.yaml` 的 Namespace 省略了标签。直接对它运行 `--matrix` 会返回 `INCOMPLETE doc[1].metadata.labels`。只有确认它没有其他标签时，才可在该 Namespace 的 `metadata` 中补写 `labels: {}`。

结构化调用用 `NamespacedName` 的 `namespace_name` 和 `name` 区分同名对象。`evaluate_scoped` 和 `evaluate_scoped_many` 返回与旧接口相同的裁决类型，证据里的策略名写成 `namespace/name`。同一 peer 中的命名空间和 Pod 条件必须同时成立。不同 peer 只需一个匹配。只有 Pod 条件时限定策略所在空间，空 namespaceSelector 可跨所有空间。

选择器的 `matchLabels` 与所有 `matchExpressions` 同时生效。已知标签中缺键符合 `NotIn` 和 `DoesNotExist`，不符合 `In` 和 `Exists`。空字符串是一个值。`In`、`NotIn` 的 `values` 必须含至少一个字符串，存在性条件可省略 `values` 或填写 `[]`。例如下面这条 peer 要求命名空间位于 east，Pod 的 role 为 client，且 mark 缺失或值不为 stop。

```yaml
- namespaceSelector:
    matchLabels: {zone: east}
  podSelector:
    matchLabels: {role: client}
    matchExpressions:
    - {key: mark, operator: NotIn, values: [stop]}
```

在 MoonBit 中沿用[安装示例](#安装库并运行示例)的两个导入。在可抛出 `@netpol.Problem` 的函数内，令 `text` 为清单的 UTF-8 文本。

```moonbit
let data = @manifest.parse_cluster(text, complete=true)
let q : @netpol.ScopedQuery = {
  source: { namespace_name: "red", name: "p" },
  destination: { namespace_name: "blue", name: "q" },
  port: 443,
}
let one = @netpol.evaluate_scoped(data, q)
let batch = @netpol.evaluate_scoped_many(data, [q, { ..q, port: 80 }])
let matrix = @netpol.evaluate_matrix(data, 443)
println(one.allowed())
println(batch[1].allowed())
println(matrix.length())
```

用上面的清单会依次输出 `true`、`false`、`12`。矩阵的每个 `MatrixCell` 绑定 `query` 和 `decision`。解析保留未知状态，可单独调用 `data.validate()`，每次求值也会校验。更多例子见[结构化测试](cluster_test.mbt)与[清单测试](manifest/cluster_test.mbt)。

## 指定查询双版比较

在 Moon-Netpol 0.3.0 模块根目录运行。第一个文件是旧版，`--compare` 后为新版，之后每三项指定源 Pod、目的 Pod 和 TCP 目的端口。`--complete` 同时声明两份快照完整。

```sh
moon run cmd/netpol --target wasm -- fixtures/cross.yaml --complete --compare fixtures/cross-local.yaml red/p blue/q 443 blue/p blue/q 443 red/p blue/q 80
```

[新版清单](fixtures/cross-local.yaml)只把第 8 份文档的对端条件改为仅保留 Pod 选择器，来源因此限于 blue 命名空间。TCP 443 的 12 个有向对中，两版均允许 8 项。上面只查了以下三项。

| 查询 | 旧版 → 新版 | 原因 |
|---|---|---|
| red/p → blue/q 443 | ALLOW → DENY，`access=LOST` | 出站仍允许，入站规则 0 不再匹配来源 |
| blue/p → blue/q 443 | DENY → ALLOW，`access=GAINED` | 出站未隔离，入站规则 0 现在命中 |
| red/p → blue/q 80 | DENY → DENY，`access=UNCHANGED` | 入站未命中原因由端口变为对端和端口，`evidence_only=true` |

每行先列最终 `access` 和两侧的许可、隔离及证据变化，再列 `before` 和 `after` 的原始裁决及证据。保留查询顺序和重复项。两版分别通过完整性和合法性检查后，若有 Namespace、Pod 增删或有效标签变化，返回 `UNSUPPORTED`，避免把环境变化归因于策略。批末出错也只输出一行诊断。结论仅覆盖列出的查询。

MoonBit 调用 `@netpol.compare_scoped_many(before, after, queries)`，其中两份快照均由 `@manifest.parse_cluster` 构造。见[完整用法、12 对手算和失败样例](docs/m2-6-1.md)。

## 全部 TCP 目的端口比较

在 Moon-Netpol 0.3.0 模块根目录运行以下命令。两版必须有相同的 Namespace、Pod 身份和有效标签。每个不同 Pod 的有向对都检查 TCP 目的端口 1–65535。

```sh
moon run cmd/netpol --target wasm -- fixtures/cross.yaml --complete --compare-all fixtures/cross-west.yaml
```

[west 清单](fixtures/cross-west.yaml)只把第 8 份文档的 `zone: east` 改为 `zone: west`，仍要求来源是 client。12 对共 786,420 项，两版都允许 458,746 项。TCP 443 上 `red/p → blue/q` 失去许可，`blue/p → blue/q` 新增许可。其他 786,418 项的最终许可相同。若只看允许总数，会漏掉这两项变化。

报告先列出覆盖数、最终和单侧的增撤、隔离及证据变化。本例检查 36 个代表查询，合并为 22 条含两版证据的闭区间。每行的 TCP 端口是区间下界，可用 `--compare` 回放。只有完整比较成功且最终许可逐项一致，才有 `same_access=true`。这时单侧仍可能变化。结论只适用于这两份快照下的普通 Pod 和 TCP，不含自身通信。

比较上限包括 200,000 个双版代表、400,000 项策略与规则证据、40,000 条合并区间。CLI 另限 4 MiB，每行预留两字节换行。超限整批返回 `UNSUPPORTED`，不输出部分统计。MoonBit 调用 `@netpol.compare_all_tcp(before, after)`。见[调用示例、独立穷举及测量方法](docs/m2-6-2.md)。

### 只看统计

如果只想知道变化规模，或完整报告因 `tcp.output` 超限，可在新版文件名后加一次 `--summary-only`。该开关仅适用于 `--complete --compare-all`。

```sh
moon run cmd/netpol --target wasm -- fixtures/cross.yaml --complete --compare-all fixtures/cross-west.yaml --summary-only
```

成功时只打印四行。首行末尾的 `mode=summary-only details=omitted omitted_ranges=22` 表示省略了 22 条合并区间的详情。覆盖量仍为 786,420 项。其余三行依次列出最终、出站、入站的旧新允许和拒绝数，以及新增、收回和相同数。两侧还列出隔离和证据变化数。这一例的入站证据改变 131,070 项，其中 131,068 项只改变了证据，见首行 `evidence_only`。

摘要仍完整比较两份快照，单独按四行检查 4 MiB 预算。默认命令超限时直接失败，不会自动切换。详见[摘要格式和边界验收](docs/m2-6-4.md)。

### 定位一条连接

已知源 Pod、目的 Pod 和 TCP 目的端口时，在新版文件名后加一次 `--locate NS/POD NS/POD PORT`。

```sh
moon run cmd/netpol --target wasm -- fixtures/cross.yaml --complete --compare-all fixtures/cross-west.yaml --locate blue/p blue/q 442
```

成功时共六行。前四行保留 786,420 项全域统计，首行末尾的 `mode=locate details=selected omitted_ranges=21` 表示 22 段中只显示一段。第五行 `selected=blue/p -> blue/q TCP 442` 是你选择的连接。末行以 `ports=1..442 | blue/p -> blue/q TCP 1` 开头，沿用完整报告的闭区间和代表端口 1。两版都拒绝 442。入站规则 0 的未命中原因从 `peer+port` 变为 `port`，所以 `evidence_only=true`。把端口换成 443 会看到 `access=GAINED`。

定位与 `--summary-only` 互斥。它照常比较全部连接和端口，只为六行输出计字节。任何错误都只报一行，完整报告超限也不会自动切换。若只需比较指定的几个查询，可用 [`--compare`](#指定查询双版比较)。见[完整输出和三空间复现](docs/m2-6-5.md)。

### 复核三空间与上限

四 Pod 时，west 和只留 Pod 条件的许可相同。给旧版和新版都加上 west 的 `green/p`（client）后，20 对共 1,310,700 项。只有 west 新增 `green/p → blue/q:443`。从同一基线改为 local、west、[拆成两个 peer](fixtures/cross-split.yaml)，分别新增 / 收回 1/1、2/1、2/0，另有 131,068、196,602、131,068 项仅改变了未命中原因。

在含 `.github/scripts` 的 0.3.0 源码仓库根目录执行以下命令，复验三组反例及三种输出的预算边界。使用 CI 的 MoonBit `1.0.0-rc1+3c0520448` 和 Python 3。原始输入与规模表见[第四轮验收](docs/m2-6-3.md)。

```sh
moon check --target wasm --deny-warn
moon test manifest/green_tcp_test.mbt --target wasm --frozen --deny-warn
moon test cmd/netpol/locate_wbtest.mbt --target wasm --frozen --deny-warn
moon test tcp_limits_wbtest.mbt --target wasm --frozen --deny-warn
moon build cmd/netpol --target wasm --release --frozen --deny-warn
python -X utf8 .github/scripts/check-tcp-cli.py wasm
```

**读懂超限诊断。** `tcp.queries` 和 `tcp.evidence` 在区间合并前计费，`tcp.ranges` 检查合并后的记录数，三者超限时摘要和定位也失败。`tcp.output` 检查所选格式的字节数。没有策略时，示例中 100 个短名 Pod 能打印 9,900 条记录，101 个的完整报告就会超过 4 MiB，显式摘要仍成功。名称长度、端口和策略都会影响结果，不能据此设定统一的 Pod 数上限。上述超限均退出 3，只打印一行诊断。

## 命令行示例

安装 [MoonBit](https://www.moonbitlang.com/download/) 后，进入 [Moon-Netpol 源码](https://github.com/Dieci-Faust/Moon-Netpol)或解压后的模块根目录，确认 [moon.mod](moon.mod) 中的版本为 `0.3.0`。首次获取依赖需要网络或已有缓存。Wasm 后端无需 Node.js 或 C 工具链。

```sh
moon update
moon run cmd/netpol --target wasm -- fixtures/policies.yaml --complete
```

若只复现本节的 0.2.0 行为，可下载 [0.2.0 发布源码](https://github.com/Dieci-Faust/Moon-Netpol/archive/1da9afbffd9a45e6b4a19899bd7bebb631d7dc84.zip)，或在新克隆的仓库中运行 `git switch --detach 1da9afbffd9a45e6b4a19899bd7bebb631d7dc84`。

省略查询参数时，CLI 对[示例清单](fixtures/policies.yaml)执行以下三项固定查询。使用自己的文件时，请在 `--complete` 后依次指定源 Pod、目的 Pod 和 TCP 目的端口。

CLI 的端口参数只接受 ASCII 十进制数字，范围为 1–65535。`0443` 按 443 处理，`4_43`、`+443`、`0x1bb` 均返回 INVALID。清单里的 YAML 数字另有[输入约定](#yaml-输入边界)。

| 查询 | 源出站 | 目的入站 | 最终结果 |
|---|---|---|---|
| web → api TCP 443 | 未隔离 | `allow-web-to-api` 的规则 0 命中 | ALLOW |
| web → api TCP 80 | 未隔离 | 已隔离，无规则命中 | DENY |
| batch → api TCP 443 | `deny-batch-egress` 选中，无允许规则 | `allow-batch-to-api` 的规则 0 命中 | DENY |

单独检查第三项时运行以下命令。

```sh
moon run cmd/netpol --target wasm -- fixtures/policies.yaml --complete batch api 443
```

**为什么入站命中仍然拒绝？** 同一方向只要有一条规则命中就允许，未隔离的方向默认允许。最终需要源出站和目的入站都允许。这里 `batch` 的出站已隔离，且没有允许规则。移除清单第 7 个文档后，该查询变成 ALLOW。

### 读懂判定证据

| 输出片段 | 含义 |
|---|---|
| `isolated=false selected=[]` | 没有策略在这个方向选中该 Pod |
| `allow-web-to-api@doc[5].spec.ingress matched=[0]` | 第 5 个 YAML 文档的第 1 条入站规则命中。文档号从 1 开始，规则下标从 0 开始 |
| `missed=[0:port]` | 规则 0 的端口不匹配。`peer` 表示对端不匹配，`peer+port` 表示两者均不匹配 |
| `matched=[] no-rules` | 该策略选中了 Pod，但在这个方向没有规则。其他选中策略仍可允许连接 |

### 退出码

脚本应先检查退出码。失败时仅输出单行诊断，换行和控制字符会被转义。批量查询中任一项出错，整批都不输出裁决或统计。

| 退出码 | 结果 | 常见情况 |
|---:|---|---|
| 0 | 分析成功 | 查询返回 ALLOW 或 DENY，比较返回报告，`--summary-only` 只给统计 |
| 2 | INVALID | 文件读取失败、非法 YAML、同空间内同类对象重名、非法表达式或端口越界 |
| 3 | UNSUPPORTED | 命名端口、未支持的选择器、隐式策略方向、双版比较的对象或标签不一致、全端口比较超限 |
| 4 | INCOMPLETE | 未声明快照完整、查无 Pod、标签未知或 M2 缺少 Namespace |

## 安装库并运行示例

Mooncakes 收录 0.3.0 后，在调用方的模块根目录执行以下命令。新建示例项目时，先执行 `moon new netpol_demo --user scratch` 和 `cd netpol_demo`。

```sh
moon update
moon add Dieci-Faust/moon_netpol@0.3.0
moon tree --json
```

只需直接依赖 Moon-Netpol。新项目的依赖树应显示 `moon_netpol@0.3.0` 和传递依赖 `moon_fwcheck@0.5.0` 均来自 `registry`。将下面两个代码块分别写入示例项目的对应文件。单空间示例也适用于 0.1.0、0.2.0，示例清单不能直接部署到集群。

**`cmd/main/moon.pkg`**

```moonbit
import {
  "Dieci-Faust/moon_netpol" @netpol,
  "Dieci-Faust/moon_netpol/manifest",
}

pkgtype(kind: "executable")
```

**`cmd/main/main.mbt`**

```moonbit
fn run() -> Unit raise @netpol.Problem {
  let text =
    #|apiVersion: v1
    #|kind: Pod
    #|metadata: {name: web, namespace: demo, labels: {role: web}}
    #|---
    #|apiVersion: v1
    #|kind: Pod
    #|metadata: {name: api, namespace: demo, labels: {role: api}}
    #|---
    #|apiVersion: networking.k8s.io/v1
    #|kind: NetworkPolicy
    #|metadata: {name: https, namespace: demo}
    #|spec:
    #|  podSelector: {matchLabels: {role: api}}
    #|  policyTypes: [Ingress]
    #|  ingress:
    #|  - ports: [{port: 443}]
  let snapshot = @manifest.parse(text, complete=true)
  let results = @netpol.evaluate_many(snapshot, [
    { source: "web", destination: "api", port: 443 },
    { source: "web", destination: "api", port: 80 },
  ])
  println(results[0].allowed())
  println(results[1].allowed())
  println(results[0].ingress.selected[0].matched_rules[0])
}

fn main {
  run() catch {
    Invalid(path, reason) => println("INVALID \{path} \{reason}")
    Unsupported(path, reason) => println("UNSUPPORTED \{path} \{reason}")
    Incomplete(path, reason) => println("INCOMPLETE \{path} \{reason}")
  }
}
```

运行 `moon run cmd/main --target wasm` 后，应看到以下三行输出。

```text
true
false
0
```

前两行表示 TCP 443 获准、TCP 80 被拒绝。最后一行是 443 命中的入站规则下标。该示例的输入固定，处理任意清单时请先检查 `selected` 和 `matched_rules` 是否为空。

### 公开接口

| 调用 | 用途 |
|---|---|
| [`@manifest.parse(text, complete=true)`](manifest/pkg.generated.mbti) | 将同一命名空间的 YAML 转为 `Snapshot` |
| [`@netpol.evaluate(snapshot, "web", "api", 443)`](pkg.generated.mbti) | 返回一次查询的 `Decision`。用 `allowed()` 取最终结果，用 `egress` 和 `ingress` 查看两侧证据 |
| [`@netpol.evaluate_many(snapshot, queries)`](batch_test.mbt) | 按输入顺序返回只读结果。每批校验一次快照，按 Pod 和方向复用策略选择。空批次仍校验快照 |
| [`@manifest.parse_cluster(text, complete=true)`](manifest/pkg.generated.mbti) | 将多命名空间 YAML 转为 `ClusterSnapshot`，保留未知标签，求值前检查完整性 |
| [`@netpol.evaluate_scoped(data, q)` 和 `@netpol.evaluate_scoped_many(data, queries)`](cluster_policy.mbt) | 使用带命名空间的 Pod 身份单查或批量查询，返回两侧证据 |
| [`@netpol.evaluate_matrix(data, 443)`](cluster_policy.mbt) | 返回指定 TCP 目的端口上所有不同 Pod 之间的有向查询及裁决 |
| [`@netpol.compare_scoped_many(before, after, queries)`](comparison.mbt) | 按查询顺序比较两版的许可、隔离和证据 |
| [`@netpol.compare_all_tcp(before, after)`](tcp_comparison.mbt) | 返回全部有向对的 TCP 统计和带双版证据的端口区间 |
| [`@netpol.Port::new(Tcp, Some(443))`](policy_test.mbt) | 直接构造 TCP 端口约束，编译器可推断协议类型，无需另行导入 Moon-Fwcheck |

解析和求值失败时抛出 `Problem`，两个参数依次是位置和原因。`queries[1].destination` 表示第 2 项的目的端。非法名称返回 `Invalid`，名称合法但查无 Pod 返回 `Incomplete`。清单中的 Pod 位置指向 `metadata`，策略位置指向 `spec`。

`Side.selected`、`Evidence.matched_rules` 和 `Evidence.missed_rules` 均只读。需要重新排序时，可用 `.iter().to_array()` 取得副本。不同调用之间不共享缓存。

## Playgrounds 联合示例

在 [Moon-Netpol 源码仓库](https://github.com/Dieci-Faust/Moon-Netpol)根目录执行以下命令。首次使用先执行 `moon update`。

```sh
moon -C examples/playgrounds run . --target wasm
```

示例通过 Mooncakes 调用 Moon-Netpol 0.1.0 的 `evaluate_many` 和 [Playgrounds 编辑器引擎 0.1.0](https://mooncakes.io/docs/Dieci-Faust/fwcheck_vscode) 的 `trace_batch`。[四行预期输出](https://github.com/Dieci-Faust/Moon-Netpol/blob/main/examples/playgrounds/expected.txt)按输入顺序列出每项的源、目的、端口、源出站与目的入站裁决，以及 INPUT 追踪结果。例如 `batch → api TCP 443` 的 NetworkPolicy 出站拒绝，而演示用的 IPv4 `filter/INPUT` 规则允许。第四项 `web → batch TCP 443` 必须判断入接口是否为 `demo0`，未提供接口时追踪显示 `UNKNOWN`。同一批中若不同 Pod 共用一个示例 IP，程序会停止且不输出部分裁决。

两列描述不同的策略输入，不能据此推断真实 Pod 网络路径。[示例源码、地址映射与手写预期](https://github.com/Dieci-Faust/Moon-Netpol/tree/main/examples/playgrounds)只随源码仓库提供，无需安装 VS Code。根库和 CLI 的依赖不变。

## 双栈 ipBlock 离线样例

从源码仓库根目录运行独立的 M3.1 样例。用法见源码树中的 `examples/ipblock/README.md`。它只用内置的合成记录和注册表依赖 `moon_fwcheck@0.3.0`，不会读取集群或本机网络配置。示例目录不随根模块打包。

```sh
moon -C examples/ipblock run . --target wasm
moon -C examples/ipblock test --target wasm --deny-warn
```

第一组在 `192.0.2.0/29` 中排除 `192.0.2.2/31` 和 `192.0.2.6/32`。目的侧检查入站时所见源地址为 .1，输出 `MATCH`。源侧检查出站时所见目的地址为 .2，输出 `MISS except[0]`。IPv6 组中 `2001:db8::6` 被第 1 项排除，末地址 `2001:db8::7` 命中。见[边界手算](docs/design.md#m31-对端地址条件)。

根模块测试不覆盖此样例。三平台 CI 已配置独立步骤，检查依赖、格式和生成接口，分别运行 Wasm、JS 测试，并将发布构建的输出与源码树中的九行手写预期 `examples/ipblock/expected.txt` 逐字节比较。该步骤已在 Windows 本地复跑，尚未在托管环境验证。

缺少所需地址返回 `INCOMPLETE`，非法地址、非法块或越界例外返回 `INVALID`。两者都没有匹配结论。不能从标签推出 IP，也不能由单个对端条件推断最终许可、真实 SNAT、DNAT 或集群路径。生产 CLI 仍拒绝非空 `ipBlock`。

## 支持范围

以 Kubernetes v1.34.0 的 `networking.k8s.io/v1` 为基准，假定 CNI 执行标准策略。工具校验模型所需的字段和下述元数据，完整的 Kubernetes API 校验仍由 API Server 负责。下表说明单空间入口 `parse` 的约束。`parse_cluster` 的对象和选择器见[跨命名空间分析](#跨命名空间分析)，方向、端口和规则语义相同。

| 条件 | 当前行为 |
|---|---|
| 对象与命名空间 | 支持 v1 Pod、可选的 v1 Namespace 和 NetworkPolicy。Pod 与策略须显式填写相同的 `metadata.namespace`。缺失返回 INCOMPLETE，空字符串或非法名称返回 INVALID |
| 标签与选择器 | 支持空选择器和 `podSelector.matchLabels`，策略顶层省略 `podSelector` 按空选择器处理。标签键值须为字符串。查询端的 `labels: {}` 表示已知为空，省略表示未知。结构化调用分别用 `Some(Map([]))` 和 `None` |
| 方向与端口 | 须显式给出非空 `policyTypes`。支持 `ingress/from`、`egress/to` 和 TCP 数字端口 1–65535。省略协议时按 TCP 处理 |
| 方向规则 | `policyTypes` 已声明 Ingress 时，省略 `ingress` 或写 `ingress: []` 都不会授予入站许可。`ingress: [{}]` 则允许所有入站对端和端口。出站同理 |
| 单条规则 | 省略对端或端口字段，或显式写空列表（如 `from: []`、`ports: []`），对应条件不限。只有键名的 `ports:` 无效 |

单空间 `parse` 仍拒绝多空间及非空值的 `namespaceSelector`、`matchExpressions`。例如 `matchExpressions: null` 视为省略，`matchExpressions: []` 在旧入口返回 UNSUPPORTED，在 `parse_cluster` 中表示没有表达式约束。两种入口均不支持 `ipBlock`、`endPort`、命名端口、其他协议、Pod 自身通信和 `hostNetwork: true`。遇到无法解释的策略会停止分析整个清单。

### YAML 输入边界

两种入口都跳过仅有分隔符或注释的空文档。证据仍按原始文档编号。只有空文档时返回 INCOMPLETE。根节点写成 `null`、空字符串或数组均为 INVALID。请使用规范的字段名和字符串键，避免同时写 `labels` 与 `Labels` 或将 `hostNetwork` 写成 `HostNetwork`。标签键本身区分大小写。

两个入口都检查 Pod、Namespace 和 NetworkPolicy 显式提供的 `metadata.labels`。数组、数字值、非法的键或值会使整份清单失败，即使出错的策略没有选中查询端点。策略自己的标签可省略，不参与 Pod 选择。Namespace 属于集群级对象，不能填写 `metadata.namespace`，旧入口仍允许省略 Namespace 标签。

显式空值可写成 `null`、`Null`、`NULL` 或 `~`。只写键而不填值的 `ports:`、`endPort:`、`ipBlock:`、`namespaceSelector:` 和 `matchExpressions:` 均为 INVALID。

| 输入 | 含义 |
|---|---|
| `ingress: null` 且声明 Ingress | 已隔离，没有允许规则。出站同理 |
| 规则中的 `from: null`、`to: null`、`ports: null` | 该条件不限。协议空值默认 TCP，端口号空值不限 TCP 端口 |
| 策略的 `podSelector: null` | 选择本命名空间所有 Pod |
| peer 中的选择器为空值 | 视为缺席。至少要有一个非空值选择器。只有 `podSelector: {}` 时仍限本空间，`namespaceSelector: {}` 才能选择全部空间 |
| `matchLabels`、`matchExpressions` 或 `values` 为空值 | 按省略处理。`In`、`NotIn` 仍要求非空列表 |
| `metadata.labels: null` | 等同省略。需要标签时返回 INCOMPLETE，确认没有标签时写 `labels: {}`。单个标签值为显式空值时返回 UNSUPPORTED，空字符串请写 `""` |

数值限制是本工具的输入约定。TCP 端口推荐写 `443`，也可写 `4_43`。`0443`、`+443`、`0x1bb` 返回 UNSUPPORTED（3）。`443.0`、`"443"`、`++443`、`1__2`、`1e_2` 返回 INVALID（2）。数字或布尔形式的标签键和值请加引号。`0123abc`、`0_abc` 和日期标签 `2024-01-01` 保留原字符串，带冒号的日期时间不符合标签语法。注解值 `"<<"` 是普通文本，裸合并键 `<<:` 仍不支持。见[输入回归](manifest/audit_test.mbt)。

**YAML 格式** 使用 UTF-8 多文档 YAML，可带一个文件开头的 BOM。建议使用 LF 或 CRLF。易歧义的字符串请加引号。解析器限制锚点、别名、标签标记、合并键、歧义标量和超过 64 层的嵌套。原始 U+0085、U+2028、U+2029 返回 UNSUPPORTED，非法原始控制字符和 `++443` 这样的端口返回 INVALID。详见[清单测试](manifest/manifest_test.mbt)。

## 构建与验证

以下命令在 Moon-Netpol 0.3.0 模块根目录执行，需要能解析 Moon-Fwcheck 0.5.0。JS 后端需安装 Node.js。发行前的隔离联调见[候选验收](docs/design.md#030-候选验收)。

```sh
moon check --target wasm --deny-warn
moon build --target wasm
moon test --target wasm
moon check --target js --deny-warn
moon build --target js
moon test --target js
```

依赖就绪后，可用 `moon run cmd/netpol --frozen --target wasm -- fixtures/policies.yaml --complete` 离线运行。安装原生 CLI 需要 C 工具链，Windows 可使用已配置 MSVC 的终端。

```sh
moon install ./cmd/netpol --bin ./_build/bin
./_build/bin/netpol fixtures/policies.yaml --complete web api 443
```

主包 0.5.0 从注册表实装通过后，可在无工作区覆盖的源码仓库副本中运行 `moon check`、`moon package --list --frozen` 和 `python -X utf8 .github/scripts/check-consumer.py`。脚本核对安装命令与模块版本、包内文件与源码，分别检查注册表 0.1.0、0.2.0 的公开接口兼容性，再用 Wasm 和 JS 对解包后的 0.3.0 执行单空间、跨空间和双版比较示例及 `--summary-only`、`--locate`。

0.1.0 发布时，Wasm、JS 和 Windows Native 各通过 37 项测试。[判定矩阵](matrix_test.mbt)覆盖 512 组组合。[独立离线对照](docs/comparison.md)中，72 项最终裁决均与手写预期和 netpol-analyzer v1.4.4 一致。对照范围限于双方支持的合成清单，未进行集群或 CNI 实测。

0.2.0 发布时，Wasm、JS 和 Windows Native 各通过 79 项测试。[从 Mooncakes 重装](docs/development-log.md)后，三个后端均复现单空间和跨空间示例的输出，并核对了三类错误。[独立小域模型](m2_model_test.mbt)核对 3,072 次双侧证据与裁决，[表达式真值表](m2_expressions_test.mbt)覆盖 2,304 组组合。[外部离线对照](docs/comparison.md)保留原有 72 项，另有跨空间 192 项及两轮 YAML 输入 96、48 项，共 408 项，均与手算和参考工具的最终裁决一致。[开发日志](docs/development-log.md)列出覆盖率、性能、已修复的反例和未测范围。

## 项目资料

[设计与规范](docs/design.md) · [路线图](ROADMAP.md) · [开发日志](docs/development-log.md) · [维护与交接](agent.md)

Moon-Netpol 采用 [MIT 许可证](LICENSE)。第三方依赖各自遵循其原有许可证，详见[依赖与设计取舍](docs/design.md)。
