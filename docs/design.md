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

## 依据与可行性

采用 Kubernetes v1.34.0 的 [networking.k8s.io/v1 类型定义](https://github.com/kubernetes/api/blob/v0.34.0/networking/v1/types.go#L45-L220) 与 [官方概念文档](https://kubernetes.io/docs/concepts/services-networking/network-policies/#the-two-sorts-of-pod-isolation)。核对 [校验规则](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/apis/networking/validation/validation.go) 和 [默认值](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/apis/networking/v1/defaults.go)。首轮要求显式方向，省略端口协议按 TCP。空的方向列表不允许任何连接；有一条空规则则允许所有对端和端口。空 peer 对象无效，空 podSelector 匹配本命名空间的所有 Pod。

| 参考 | 考察结果 | 本轮取舍 |
|---|---|---|
| [Cyclonus v0.5.6](https://github.com/mattfenwick/cyclonus/tree/v0.5.6)，MIT | 将预期矩阵、策略分析和集群探测分开 | 用独立手写预期，不接探测器 |
| [netpol-analyzer v1.4.4](https://github.com/np-guard/netpol-analyzer/tree/v1.4.4)，Apache-2.0 | Go 库与 CLI 支持离线清单、单次查询和解释 | 参考逐端解释，保留未来离线对照选项，不引入 Go 运行时 |
| [Moon-Fwcheck v0.3.0](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/v0.3.0/pkg.generated.mbti)，Apache-2.0 | 附件 probe 通过注册表根包验证双栈、端口集合和协议 | 业务只需 Protocol 和 PortRange，无上游接口变更需求 |
| [moonbit-community/yaml 0.0.10](https://github.com/moonbit-community/yaml.mbt)，MIT | Wasm 和 JS 均正确读取 7 份文档和嵌套选择器，能检测重复键 | 用 Mooncakes 正式包。保留字段路径，限制歧义标量 |
| [bobzhang/yaml 0.1.3](https://github.com/bobzhang/yaml)，Apache-2.0 | 对附件第 5 份文档，实测把 matchLabels 放到 podSelector 的同级 | 排除该版本，固定嵌套选择器回归 |

前两项为资料审查，未执行外部工具。维护成本集中在 Kubernetes 输入归一化、清单完整性和对照样例。独立库让 MoonBit 消费者直接使用结构化对象，无须 Kubernetes 客户端、iptables 翻译或另一个配套仓。

## 分层与不变量

1. 根包只依赖 Moon-Fwcheck 公开根包。用固定标签和可选的方向规则数组表示快照。方向缺席、方向存在但规则为空、规则存在但条件为空是三种不同状态。端口限制在 1–65535，再由公开网络类型检查匹配。
2. 每侧扫描本方向所有选中策略，保留策略位置和每条命中规则的下标。标签键值全部相等才匹配。规则内对端列表和端口列表各取并集，两组条件取交集。没有选中策略则该方向放行，否则至少命中一条规则才放行。最终取两侧交集，始终保留两侧证据。对小清单采用直接遍历，不建索引。
3. manifest 包把 YAML 转为同一个模型。输入错误、无法建模的条件、信息不足各自携带位置和原因。对无法安全解释的清单整体停止求值，即使条件可能与本次查询无关。这样不会丢弃一条影响隔离的策略。
4. cmd/netpol 仅读取指定离线文件、接收完整性声明、选择查询和展示结果。文件读取由 [moonbitlang/x 0.5.10](https://github.com/moonbitlang/x) 的 fs 包提供，Apache-2.0。没有集群访问或发包路径。
