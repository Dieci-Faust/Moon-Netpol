# 首轮设计与手写验收表

## 先确定答案

固定输入 [policies.yaml](../fixtures/policies.yaml) 来自启动包，7 个 YAML 文档。假定 demo 命名空间中清单完整、底层网络可达、普通 Pod 之间直连，CNI 执行标准 NetworkPolicy。只判断发起连接的策略许可。没有集群、CNI 版本或服务存活的实测数据。

文档号从 1 开始，规则下标从 0 开始。5 和 6 分别是 allow-web-to-api 和 allow-batch-to-api，均选中 api 的入站。7 是 deny-batch-egress，选中 batch 的出站，允许列表为空。

| 源 → 目的 | TCP | 源出站 | 目的入站 | 策略结论 |
|---|---:|---|---|---|
| web → api | 443 | 未隔离 | 已隔离，5 的 ingress[0] 命中 | ALLOW |
| web → api | 80 | 未隔离 | 已隔离，5 和 6 均未命中 | DENY |
| batch → api | 443 | 已隔离，7 无允许规则 | 已隔离，6 的 ingress[0] 命中 | DENY |
| 去掉 7 后 batch → api | 443 | 未隔离 | 已隔离，6 的 ingress[0] 命中 | ALLOW |

交换 5 和 6，三项结论和命中策略名不变，位置跟随输入。给同方向再加一条隔离但无允许规则的策略，不撤销已有允许。将端口改为 0、65536 或字符串 "443" 属于输入错误；改为 https、增加 namespaceSelector 或省略显式 policyTypes 暂不支持；未声明完整、缺失查询对象或标签信息时返回信息不足。后三类都不能产生 ALLOW 或 DENY。

## M1.1 补充验收

| 输入或操作 | 手写预期 |
|---|---|
| 调用方尝试清空选中策略或命中下标 | 公开证据只读，编译器拒绝写入。修改原快照也不能改变已有裁决 |
| 结构化策略把 batch 写成带尾空格的标签 | 与 YAML 一样报 INVALID，保留错误路径，不能因未选中而放行 |
| 查询空名、非法资源名、格式合法但找不到的 Pod | 前两项 INVALID，后一项 INCOMPLETE |
| web → api 80 | 策略 5 的规则 0 端口不匹配，策略 6 的规则 0 同时不匹配对端和端口 |
| batch → api 443 | 策略 7 出站规则为空，入站策略 5 对端不符，6 命中 |
| 同时有「对端正确但端口错误」和「端口正确但对端错误」两条规则 | 不允许跨规则或跨策略拼出一次命中 |
| 同一快照按不同端口、对端及顺序重复查询 | 批量与逐次求值的每侧状态及全部证据相同。任何一项失败都不返回部分矩阵 |

### M1.1 审核回归

- 非法双正号端口（如 `++443`）不得被读成整数，返回 INVALID。注释和规则之间出现原始 U+0085、U+2028 或 U+2029 时，不同 YAML 版本对换行的处理不同，返回 UNSUPPORTED。
- 文件开头的单个 UTF-8 BOM 及 CRLF 不改变矩阵或文档号。原始非法控制字符不得截断清单；转义后进入诊断的换行和控制字符必须显示为单行可读文本。
- 完整快照中的空命名空间是非法值。显式值错误指向具体字段，解析后再改名或重名也应指向原文档中的 metadata.name。未声明完整、缺少命名空间和命名空间值非法要区分。

## M1.2 公开接口与校验预期

- 先校验整个快照，再校验查询。重复的 Pod 或策略即使还包含非法标签，也先报告第二次出现的名称位置。单查、批量和空批次结果一致。删除重复项后可再次使用原快照。
- 标签键的 DNS 前缀和名称之间只允许一个斜杠。前缀上限 253，名称上限 63，两部分均不可为空。无前缀时直接校验名称。非 ASCII 字符不能因为拆分方式改变而通过。
- 独立消费者只直接依赖本模块，可构造 TCP 端口、解析清单、读取双侧证据，并从 Problem 取得位置和原因。保留 M1.1 的公开签名。

## 依据与可行性

采用 Kubernetes v1.34.0 的 [networking.k8s.io/v1 类型定义](https://github.com/kubernetes/api/blob/v0.34.0/networking/v1/types.go#L45-L220) 与 [官方概念文档](https://kubernetes.io/docs/concepts/services-networking/network-policies/#the-two-sorts-of-pod-isolation)。核对 [校验规则](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/apis/networking/validation/validation.go) 和 [默认值](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/apis/networking/v1/defaults.go)。首轮要求显式方向，省略端口协议按 TCP。空的方向列表不允许任何连接；有一条空规则则允许所有对端和端口。空 peer 对象无效，空 podSelector 匹配本命名空间的所有 Pod。

| 参考 | 考察结果 | 本轮取舍 |
|---|---|---|
| [Cyclonus v0.5.6](https://github.com/mattfenwick/cyclonus/tree/v0.5.6)，MIT | 将预期矩阵、策略分析和集群探测分开 | 用独立手写预期，不接探测器 |
| [netpol-analyzer v1.4.4](https://github.com/np-guard/netpol-analyzer/tree/v1.4.4)，Apache-2.0 | Go 库与 CLI 支持离线清单、单次查询和解释 | 仅供[独立离线对照](comparison.md)，正式模块无需 Go |
| [Moon-Fwcheck v0.3.0](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/v0.3.0/pkg.generated.mbti)，Apache-2.0 | 附件 probe 通过注册表根包验证双栈、端口集合和协议 | 业务只需 Protocol 和 PortRange，无上游接口变更需求 |
| [moonbit-community/yaml 0.0.10](https://github.com/moonbit-community/yaml.mbt)，MIT | Wasm 和 JS 均正确读取 7 份文档和嵌套选择器，能检测重复键 | 用 Mooncakes 正式包。保留字段路径，限制歧义标量 |
| [bobzhang/yaml 0.1.3](https://github.com/bobzhang/yaml)，Apache-2.0 | 对附件第 5 份文档，实测把 matchLabels 放到 podSelector 的同级 | 排除该版本，固定嵌套选择器回归 |

M1 首轮仅审查前两项的资料。M1.2 在固定版本的 netpol-analyzer 上核对 72 项最终许可。维护成本集中在 Kubernetes 输入归一化、清单完整性和对照样例。独立库让 MoonBit 消费者直接使用结构化对象，无须 Kubernetes 客户端、iptables 翻译或另一个配套仓。

## 分层与不变量

1. 根包的外部依赖只用 Moon-Fwcheck 公开根包。名称和标签校验由本仓 internal/syntax 提供。方向缺席、方向存在但规则为空、规则存在但条件为空是三种不同状态。端口限制在 1–65535，再由公开网络类型检查匹配。
2. 标签键值全部相等才匹配。规则内对端列表和端口列表各取并集，两组条件取交集。没有选中策略则该方向放行，否则至少命中一条规则才放行。最终取两侧交集。每条选中策略都保留位置，规则按原下标记录命中或未命中原因。两侧和两组条件都要计算，避免短路丢失证据。
3. manifest 包把 YAML 转为同一个模型。输入错误、无法建模的条件、信息不足各自携带位置和原因。对无法安全解释的清单整体停止求值，即使条件可能与本次查询无关。这样不会丢弃一条影响隔离的策略。
4. cmd/netpol 仅读取指定离线文件、接收完整性声明、选择查询和展示结果。文件读取由 [moonbitlang/x 0.5.10](https://github.com/moonbitlang/x) 的 fs 包提供，Apache-2.0。没有集群访问或发包路径。

## 批量求值

单次和批量入口调用同一判定函数。先检查快照并按名称建立 Pod 索引，随后按输入顺序求值。每个方向单独保存「被选中的 Pod → 适用策略和规则」的映射，首次遇到一个 Pod 才遍历该方向策略。查询时再次按对端和端口匹配各条规则。若同一目的 Pod 被 20 个源查询，目的端的策略选择只做一次，规则匹配仍做 20 次。

映射只在调用期间存在，快照可在下一次调用前编辑。缓存空间随实际查询涉及的 Pod 和选中策略数增长。批量返回完整只读证据会占用与输出规模相应的内存。只要一项出错，就抛出 Problem，调用方收不到部分结果。
