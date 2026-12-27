# Moon-Netpol

用 MoonBit 离线判断同一命名空间内两个普通 Pod 能否按 NetworkPolicy 发起 TCP 连接。可单次或批量查询，输出源出站、目的入站各自的隔离状态、选中策略、命中规则与未命中原因。无需连接集群。

## 从 Mooncakes 安装库

在已有的 [MoonBit](https://www.moonbitlang.com/download/) 模块根目录执行以下命令。只需直接依赖 [Moon-Netpol](https://mooncakes.io/docs/Dieci-Faust/moon_netpol)，Moon-Fwcheck 由注册表自动解析。

```sh
moon add Dieci-Faust/moon_netpol@0.1.0
moon tree --json
```

从空目录开始可先执行 `moon new netpol_demo --user scratch` 和 `cd netpol_demo`，再添加依赖。将[库示例](#库与交接)的两段代码分别写入 `cmd/main/moon.pkg` 和 `cmd/main/main.mbt`，执行 `moon run cmd/main --target wasm`。

## 从源码运行 CLI

需要 [MoonBit](https://www.moonbitlang.com/download/)。JS 后端另需 Node.js。首次获取 Mooncakes 依赖需要网络或本机已有缓存。

```sh
git clone https://github.com/Dieci-Faust/Moon-Netpol.git
cd Moon-Netpol
moon update
moon tree --json
moon run cmd/netpol --target wasm -- fixtures/policies.yaml --complete
moon run cmd/netpol --target js -- fixtures/policies.yaml --complete batch api 443
```

第一条运行命令查询 [合成清单](fixtures/policies.yaml) 的三项固定组合。第二条指定源 Pod、目的 Pod 和 TCP 目的端口，可换成自己清单中的名字。

| 查询 | 结果 | 源出站 | 目的入站 |
|---|---|---|---|
| web → api TCP 443 | ALLOW | 未隔离 | allow-web-to-api 的 ingress[0] 命中 |
| web → api TCP 80 | DENY | 未隔离 | 已隔离，无规则命中 |
| batch → api TCP 443 | DENY | deny-batch-egress 选中，无允许规则 | allow-batch-to-api 的 ingress[0] 命中 |

示例输出中，`allow-web-to-api@doc[5].spec.ingress matched=[0]` 指第 5 个 YAML 文档的第一条入站规则。文档号从 1 开始，数组下标从 0 开始。选中策略会导致该方向隔离，只有命中规则才贡献允许。相同方向取所有策略的并集，两个方向都通过才允许。删掉第 7 个文档会让第三项变为 ALLOW。

例如，web 访问 TCP 80 时，`allow-web-to-api` 显示 `missed=[0:port]`，对端匹配但端口不符。另一条策略显示 `missed=[0:peer+port]`，对端和端口都不符。单独的 `peer` 表示只有对端不符。batch 的出站策略显示 `no-rules`，表示该方向没有允许规则。未命中的规则不会抵消其他规则的允许。

**仅当确认相关 Pod 和该命名空间的全部 NetworkPolicy 都已提供时，才传 `--complete`。** 工具无法自行证明快照完整。未声明时不输出裁决。一条查询信息不足时整张示例矩阵停止输出。

| 退出码 | 含义 | 例子 |
|---:|---|---|
| 0 | 得到 ALLOW 或 DENY | 确定拒绝属于有效分析结果 |
| 2 | INVALID | 文件读取失败、非法 YAML、重复名称、端口越界 |
| 3 | UNSUPPORTED | 命名端口、未建模的选择器、隐式方向 |
| 4 | INCOMPLETE | 未声明完整、查无 Pod、查询端标签未知 |

CLI 诊断占一行，文件名、字段和原因中的换行及控制字符会被转义。脚本应先检查退出码，只有退出码 0 才读取裁决。

## 构建与安装

```sh
moon check --target wasm --deny-warn
moon build --target wasm
moon test --target wasm
moon check --target js --deny-warn
moon build --target js
moon test --target js
```

可在已配置原生 C 工具链的终端安装本地 CLI。Windows 可用已配置 MSVC 环境的终端。以下命令只写项目的构建目录。

```sh
moon install ./cmd/netpol --bin ./_build/bin
./_build/bin/netpol fixtures/policies.yaml --complete web api 443
```

Wasm 和 JS 运行示例不需要原生 C 工具链。依赖已就绪后可用 `moon run cmd/netpol --frozen --target wasm -- fixtures/policies.yaml --complete` 离线运行。

## 输入约定

- 以 Kubernetes v1.34.0 的 `networking.k8s.io/v1` 为基准。清单使用 UTF-8 多文档 YAML，可带文件开头的单个 BOM，支持 v1 Pod、可选的 v1 Namespace 和 NetworkPolicy。Pod 与策略均须显式填写相同的 `metadata.namespace`。缺少该字段返回 INCOMPLETE，空字符串或非法名称返回 INVALID。
- 查询端的 `metadata.labels: {}` 表示已知空标签。省略标签按信息未知处理。仅接受字符串标签，易歧义的字符串请加引号。支持空选择器和 `podSelector.matchLabels`。策略顶层省略 `podSelector` 按空选择器处理。
- 策略须有非空 `policyTypes`。支持 ingress/from、egress/to 和 TCP 数字端口 1–65535。协议省略时按 TCP。方向规则列表省略或为空时不贡献允许。单条规则中的 peer 或 ports 列表省略或为空时，该条件不限。
- 跨命名空间、`namespaceSelector`、`matchExpressions`、`ipBlock`、`endPort`、命名端口、其他协议、Pod 自身通信及 `hostNetwork: true` 暂不支持。发现无法解释的策略时停止分析整个清单。
- YAML 解析使用 [moonbit-community/yaml 0.0.10](https://github.com/moonbit-community/yaml.mbt)（MIT）。限制锚点、别名、标签标记、合并键、歧义标量和超过 64 层的嵌套。只校验与本模型有关的字段，不覆盖 Kubernetes API Server 的完整校验。
- 建议使用 LF 或 CRLF 换行。原始 U+0085、U+2028、U+2029 在不同 YAML 版本中可能改变注释范围，整份清单返回 UNSUPPORTED。非法原始控制字符和 `++443` 这样的双正号端口会返回 INVALID。
- 假定底层网络可达且 CNI 执行标准策略。结果只描述发起连接的策略许可，无法证明端口在监听、Service 转发正确或网络实际可达。

## 库与交接

根包 `Dieci-Faust/moon_netpol` 的 [evaluate](pkg.generated.mbti) 接收结构化快照，返回带两侧证据的 Decision，失败时抛出带位置和原因的 Problem。[manifest.parse](manifest/pkg.generated.mbti) 可将 YAML 转为快照。两个入口共用名称、标签键和值的校验规则。空查询名或非法名称返回 INVALID，格式合法却找不到的 Pod 返回 INCOMPLETE。

在消费者模块中，使用以下 `moon.pkg` 和 `main.mbt`。本例仅用两个 Pod 和一条策略的必要字段演示离线分析，不可直接部署。命令入口运行后依次输出 `true`、`false` 和 `0`，最后一项是命中规则的下标。

```moonbit
import {
  "Dieci-Faust/moon_netpol" @netpol,
  "Dieci-Faust/moon_netpol/manifest",
}

pkgtype(kind: "executable")
```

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

只查一项可用 `@netpol.evaluate(snapshot, "web", "api", 443)`。自行构造快照时，`@netpol.Port::new(Tcp, Some(443))` 可推断协议类型，无需额外导入 Moon-Fwcheck。Pod 的 `labels` 用 `None` 表示未知，用 `Some(Map([]))` 表示已知为空。清单中的 Pod 位置指向 metadata，策略位置指向 spec。

每批只校验一次快照，同一 Pod 的同方向策略选择也只做一次。任一查询出错时整批失败，`queries[1].destination` 指第二项的目的端。空批次仍检查快照完整性。不同调用之间不共享缓存。M1.1 将 `Side.selected` 和 `Evidence.matched_rules` 改为只读数组，新增的 `missed_rules` 同样只读。需要修改展示顺序时，可用 `.iter().to_array()` 取得副本。

参考 [单次调用](policy_test.mbt)、[批量调用](batch_test.mbt) 和 [文件测试](manifest/manifest_test.mbt)。运行 `moon bench . --target js --release` 或 `moon bench . --target wasm --release` 可在本机对比 64 次单查与一次批量查询。

[架构、规范与手写矩阵](docs/design.md) · [外部离线对照](docs/comparison.md) · [路线图](ROADMAP.md) · [开发日志](docs/development-log.md) · [接手说明](agent.md) · [三平台 CI](https://github.com/Dieci-Faust/Moon-Netpol/actions/workflows/ci.yml)

## 许可证

Moon-Netpol 采用 [MIT 许可证](LICENSE)。第三方依赖各自遵循其原有许可证，详见[依赖与设计取舍](docs/design.md)。
