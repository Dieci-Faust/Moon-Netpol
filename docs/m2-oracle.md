# M2 手算预期

本表在 M2 生产代码开发前冻结。只根据输入与 Kubernetes v1.34.0 语义计算，程序输出不参与预期生成。文档号从 1 开始，规则下标从 0 开始。仅考虑不同普通 Pod 发起的 TCP 连接。每个场景均声明完整，除非特意移除信息。

## 跨命名空间样本

按顺序提供以下 8 份文档。令 A、B、C、D 分别代表 red/p、red/q、blue/p、blue/q。

| 文档 | 对象 | 标签或约束 |
|---|---|---|
| 1、2 | Namespace red、blue | 分别为 zone=east、zone=west |
| 3、4 | red/p、red/q | 分别为 role=client 且 mark=""、role=api |
| 5、6 | blue/p、blue/q | 分别为 role=client 且 mark=stop、role=api |
| 7 | red/gate | 仅出站，选择 role=client。规则 0 仅允许 zone=west 的命名空间内 role=api 的 Pod，TCP 443 |
| 8 | blue/gate | 仅入站，选择 role=api。规则 0 仅允许 zone=east 的命名空间内 role=client 的 Pod，TCP 443 |

初始两项 peer 各用同一个对象放入两种选择器。下表每格依次列 TCP 443、80。✓ 表示允许，× 表示拒绝。每行从初始场景独立变化，未列出的 B→A、B→C、C→A、C→B、D→A、D→B、D→C 均为 ✓✓，两侧均未隔离。

| 场景 | A→B | A→C | A→D | B→D | C→D |
|---|---|---|---|---|---|
| 初始 | ×× | ×× | ✓× | ×× | ×× |
| 交换 7 和 8 的顺序 | ×× | ×× | ✓× | ×× | ×× |
| 8 的 peer 拆成两个独立 peer，分别保留原命名空间条件和 Pod 条件 | ×× | ×× | ✓× | ✓× | ✓× |
| 8 仅保留 Pod 条件 | ×× | ×× | ×× | ×× | ✓× |
| 8 仅保留空 namespaceSelector | ×× | ×× | ✓× | ✓× | ✓× |
| 8 的 Pod 条件再要求 mark Exists、mark In [""]、mark NotIn [stop]、absent DoesNotExist | ×× | ×× | ✓× | ×× | ×× |
| 8 的 peer 改为空 namespaceSelector 与 mark NotIn [stop] | ×× | ×× | ✓× | ✓× | ×× |
| 7 的端口改为 80 | ×× | ×× | ×× | ×× | ×× |

初始 A→D 的 443 两侧都命中规则 0，80 两侧均只因端口不匹配而拒绝。最后一行 A→D 的 443 只有入站命中，80 只有出站命中。初始 B→D 的 80 出站未隔离，入站因对端与端口均不符而拒绝。C→B 不能选中任一异命名空间的同名策略。交换文档后证据中的文档号随之变化。

## 选择器真值表

依据 [apimachinery v0.34.0 的 Requirement.Matches](https://github.com/kubernetes/apimachinery/blob/v0.34.0/pkg/labels/selector.go#L235-L263)。其中第 254–259 行明确规定已知标签集中缺键时 NotIn 命中。空字符串是合法的值。未知标签集不能按缺键处理。

| 已知标签 | k In [""] | k NotIn [""] | k Exists | k DoesNotExist | matchLabels k="" |
|---|---|---|---|---|---|
| 无 k | × | ✓ | × | ✓ | × |
| k="" | ✓ | × | ✓ | × | ✓ |
| k=x | × | ✓ | ✓ | × | × |

重复相同条件不影响结果，In 中的重复值也不影响。k=x 与 k NotIn [x] 同时要求则无人匹配，条件冲突本身合法。In、NotIn 缺 values 或列表为空，以及 Exists、DoesNotExist 给非空列表均为 INVALID。后两者可省略 values 或写空列表。非字符串元素、非法键值、非列表 values、未知运算符均拒绝。整条空规则与空 peer 对象须区分，前者全匹配，后者非法。

## 错误与变异

- 未声明完整、相关 Namespace 或查询 Pod 缺失、依赖的标签集未知均为 INCOMPLETE。将 1 的已知标签改为空映射时 A→D 的 443 因入站拒绝，改为未知则不能裁决。
- 同一种对象在同一命名空间重名或 Namespace 重名为 INVALID。不同命名空间可重名。查询同一完整身份的 Pod 自身为 UNSUPPORTED。命名端口、ipBlock 仍为 UNSUPPORTED。
- 批次交错查询 A→D、C→B、C→D、A→B、A→D 的 443，顺序为允许、允许、拒绝、拒绝、允许。最后再附加缺失目的 Pod 时整批 INCOMPLETE，无任何部分裁决。空批次仍需拒绝非法快照。
- 在 8 之外再加选中 D、只允许 C 的入站 TCP 80 的本地策略，C→D 改为 ×✓，A→D 仍为 ✓×。再加一条无允许规则的同向策略也不撤销已授予的许可。换序不改变许可和命中策略身份。
- 将 8 的规则改为分别匹配 A 的 80、C 的 443。A→D 的 443 入站仍拒绝，规则 0 未命中端口，规则 1 未命中对端，不能拼接。
