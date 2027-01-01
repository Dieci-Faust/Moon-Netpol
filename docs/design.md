# 设计与手写验收表

## M2.6.4 全端口仅摘要

输入固定为 `FILE --complete --compare-all OTHER --summary-only`。开关只认最后一个独立参数。错位、重复、拼错、少给 OTHER 或混入其他入口均拒绝。参数形状错误先于读文件。缺 `--complete` 时，合法文件仍报 `INCOMPLETE before.snapshot`。保留双版解析、完整性、身份和标签检查，包括无查询对的快照。

两种模式都先取得完整的 `TcpComparison`，沿用下面的四项上限。完整模式输出不变。显式摘要仍输出同样四行统计，在首行末追加 ` mode=summary-only details=omitted omitted_ranges=N`，无区间行。N 是所有合并区间数，含未变区间，空域也标明省略 0 条。按所选格式的全部文本预留换行，末行超一字节也只能报 `UNSUPPORTED tcp.output`，不得重试另一种格式。

- 四 Pod west 的两侧各允许 9 × 65,535 + 1 = 589,816 项。入站证据变 2 × 65,535 项，其中 2 项也改变许可。出站及两侧隔离不变。12 对中 5 对各三段，其余各一段，省略 22 条。三空间按[下表](#m263-三空间全端口对照)核对。
- [两 Pod 的最后一字节](m2-6-3.md#哪项预算先用完)只改变反向策略名。正向 4,260 个偶数仍允许，收回 65,535 − 4,260 = 61,275 项。反向全允许，合计允许 69,795 项。两对入站都从未隔离变为隔离，故隔离和证据各变 131,070 项，仅证据变化为零。两份摘要都省略 8,522 条，完整报告预算分别恰好用完和超一字节。

## M2.6.3 三空间全端口对照

沿用 [green/p 的两份文档](../manifest/peer_variants_test.mbt)，两版均追加。在旧版顺序下 A、B、C、D、E 分别是 red/p、red/q、blue/p、blue/q、green/p。令 P = 65,535。20 对中仅 A 的四条出站和 D 的四条入站隔离，A→D 重叠。出站只放行 A→D 的 443，基线入站也只放行该对的 443。两侧各允许 16P + 1，最终允许 13P + 1，拒绝 7P − 1。对 D 的来源集合直接按清单列出，避免用被测选择器推导预期。

| 文档 8 | D 在 443 放行的来源 | 最终及入站新增 / 收回 | 入站证据变化 | 仅证据变化 |
|---|---|---|---:|---:|
| cross，east 且 client | A | 0 / 0 | 0 | 0 |
| local，blue 内的 client | C | 1 / 1 | 131,070 | 131,068 |
| west，west 且 client | C、E | 2 / 1 | 196,605 | 196,602 |
| split，east 或 blue 内的 client | A、B、C | 2 / 0 | 131,070 | 131,068 |

出站选中 red/gate（文档 7），入站选中 blue/gate（文档 8），规则下标均为 0。按对端与端口的两个真值区分命中、只错对端、只错端口、两者均错。改变来源成员资格时，在其余 P − 1 个端口只改变未命中原因。两侧隔离、出站许可和出站证据均无变化。每个受限对必须分成 1–442、443、444–65535 三段，另 13 对各一段，共 34 段。合并前每组有 20 × 3 个代表，(4 + 4) × 3 × 2 版 × (1 策略 + 1 规则) = 96 项证据。

## M2.6.2 全部有向对与 TCP 目的端口

先冻结[第三轮手算与边界](m2-6-2.md)。复用双版全量校验，按旧版 Pod 顺序枚举全部不同身份的有向对，新版按身份定位。范围只含 TCP 1–65535。每条规则的端口条件只能是精确值或不限。两版所有精确值去重排序，各自成一段，空隙各成一个非空闭区间。段内所有端口测试的真值相同，标签和对端固定，因此两侧完整证据恒定。取下界为代表，按上界减下界加一加权。只有同一有向对内相邻段的旧、新完整裁决分别相等时才能合并。

| 控制项 | 包含上限与失败行为 |
|---|---|
| 双版代表查询 | 有向对 × 切分段数 ≤ 200,000。对数先用 Int64 算出并检查，再乘段数或 65,535 |
| 证据 | 两版两方向每个代表按每份选中策略加一、每条规则再加一，合计 ≤ 400,000。按选择结果事先核算，合并不退还 |
| API 输出 | 合并后所有区间 ≤ 40,000 条，含未变的证据。每条携带下界的完整双版比较和闭区间上界 |
| CLI 输出 | UTF-8 文本每行预留两字节换行（Windows Native 实测 CRLF），合计至多 4 MiB。LF 后端也按同一上界检查，先验整批再打印 |

上限独立，任一超出均报 Unsupported，整批无结果。预算针对比较，输入文件读取、解析、完整验证与规则索引另受输入规模影响。端口表按规则索引，对端按有向对判断，避免每段反复扫描全部端口和 peer。分开累计最终、出入站的旧新许可、新增与收回、隔离和证据变化，保留仅证据变化数。覆盖计数必须等于有向对数 × 65,535，且没有新增或收回，才报告域内最终许可相同。少于两个 Pod 仍验证完整快照并明确显示空域。

## M2.6.1 固定快照双版比较

先按[专项手算](m2-6-1.md)冻结预期。输入为两份独立、完整的 `ClusterSnapshot` 和同一批显式 `ScopedQuery`。先按旧、新顺序各建立一次批量索引，检查整个快照。结构化错误和 CLI 清单错误保留原分类和位置，用 `before` 或 `after` 标明来源。两个快照都合法后，按 Namespace 名和 Pod 完整身份核对双向成员关系及全部有效标签，包括未查询对象与空命名空间。比较键和值，忽略标签顺序和对象坐标。Namespace 的系统名称标签按既有规则补齐。策略的增删、顺序、内容和位置都允许不同。

对象或标签不一致时停止纯策略归因，返回 `Unsupported`，说明变更对象及所在版本。未声明完整、未知标签或悬空引用沿用 `Incomplete`，非法对象沿用 `Invalid`。共同查询按 `queries[i]` 定位，末项失败时整批无结果。API 空批次仍检查两个快照及其一致性。CLI 要求至少一项。

两版独立复用 `ScopedBatch`，缓存互不共享。按输入次序逐项绑定查询与两份完整裁决。最终、出站、入站的许可分别按假到真为新增、真到假为收回，否则不变。单列两侧隔离变化。证据按有序策略、位置、规则下标、命中与未命中原因比较。两侧许可和隔离均相同且证据不同才是仅证据变化。未选中的策略文本变化未必改变证据。比较结论只覆盖所列查询。

## 第二轮审计的回归预期

按候选提交 b02e1be 核对送审清单。先固定以下预期，再改解析和查询。

- D2　给任意 NetworkPolicy 或 Namespace 填写 `labels: []`、`labels: {x: 1}`、非法键或裸空字段，两条路径都应报 INVALID，不输出裁决。Namespace 不允许填写 `metadata.namespace`。旧入口仍接受未提供 Namespace 标签的单空间夹具，策略自身标签不影响选择。
- D3　只有键而没有值的 `endPort:`、`ipBlock:`、`namespaceSelector:`、`matchExpressions:` 为 INVALID。显式 null 仍按省略处理。旧入口中 `matchExpressions: []` 保留 UNSUPPORTED。
- D4　CLI 先拆分参数，检查 `namespace/name` 格式及端口数字。快照有效时，每个已构造的查询先检查端口范围，再依次检查源和目的身份的语法，最后依次查找对象。源 Pod 缺失与目的名 Bad 同时出现时，两条入口均报目的名称 INVALID。任一项失败，批次不返回已算出的行。
- D5　夹具 web 的注解值写成 `"<<"` 不影响 443 许可。将 Pod 的角色和选择器一同改为 `0123abc` 仍允许，只改 Pod 则拒绝。裸合并键、真实进制数字、带前导零的数字及去掉下划线后形成这些数字的拼写仍拒绝。CLI 端口 `0443` 为十进制 443，YAML 中同样的拼写仍拒绝。

## 0.2.0 兼容性与安装验收

发布验收分开记录旧版兼容性与新版安装结果。README 安装命令必须完整指定模块版本 0.2.0，旧接口始终以 0.1.0 为本轮对照基线。候选阶段只在临时工作区接入待测包，正式发布后另建无工作区的调用方，从注册表安装 0.2.0，按下列相同预期复验。复验时逐项比对注册表索引、下载 ZIP 与发布包的 SHA-256，核对安装文件和所有依赖来源。实测结果见[开发日志](development-log.md)。

从源码目录确定包内必需文件。漏掉许可证、CLI 入口、示例清单、项目文档、源码、测试或公开接口时，打包检查应失败。包内每项需与本次候选内容一致，独立示例与构建缓存不随包分发。

以注册表 0.1.0 的根包和 manifest 包为旧接口基准。原有结构体字段、错误变体、方法与函数签名必须保留。旧调用方先使用注册表版本，再只切换待测模块至候选包，原样运行 README 的单空间示例，预期均为 true、false、0。候选的跨空间示例用 cross.yaml，预期为 true、false、12。其余依赖只允许来自注册表。

旧 CLI 仍用两条不带空间的 Pod 名称。旧三项查询与单查要保留完整输出，错误分别复核 INVALID/2、UNSUPPORTED/3、INCOMPLETE/4。新入口在末项失败时只能输出一行诊断。前述兼容要求不涵盖已经明确记录的 YAML 输入修正，空文档、显式空值及歧义字段另按下表验证。

## M2 发布前复核的手算预期

- 双空间夹具尾随空文档仍有 12 格，443 端口 8 项允许。第 7 份策略前插入空文档后，原两个策略的证据分别移至 doc[8] 和 doc[9]。只含空文档时信息不足。显式根标量不是资源，不能默默跳过。
- 选中目的 Pod 的入站策略在 `ingress: null`、`ingress: ~`、空列表或省略时都隔离且不授权。空值对端列表、端口列表不加约束。协议空值默认 TCP，端口空值不限制 TCP 端口。空值 peer 选择器等同缺席，不能因此扩大到所有命名空间。只有键而未写值的 `ports:` 仍按原契约拒绝。
- 显式空值拼写为 `null`、`Null`、`NULL`、`~`。对存在性条件，values 为空值与空列表等价，对 In/NotIn 缺值非法。标签集合为 null 时不证明已知为空，须提供 `{}` 才能证明。标签和表达式的单个值仍要求字符串。必需名称和 kind 不能为 null。引号内的 null 字样保留原值。
- [sigs.k8s.io/yaml](https://github.com/kubernetes/kubernetes/blob/v1.34.0/vendor/sigs.k8s.io/yaml/yaml.go#L146-L168) 先解码到 interface{}。[yaml.v2 的解码分支](https://github.com/kubernetes/kubernetes/blob/v1.34.0/vendor/go.yaml.in/yaml/v2/decode.go#L470-L484) 将时间戳还原为输入原串。标签中的裸日期 2024-01-01 和引号日期应被同一选择器选中，若入站策略无规则则均拒绝。带冒号的时间串不是合法标签值。
- 矩阵大小先按 64 位计算。46,341 个 Pod 有 2,147,441,940 格，46,342 个有 2,147,534,622 格，后者在分配前拒绝。单空间已知标签夹具的新旧入口应得到相同的裁决和逐项证据，策略名只差空间前缀。
- 部分 Go 结构体解码器忽略字段大小写，而 Kubernetes 严格解码可以拒绝同一份输入。Pod 的 HostNetwork 或同一 metadata 中并存 labels 和 Labels 都不能用来推断许可。只检查模型读取的字段名，真正的标签键 role 与 Role 要按不同字符串处理。

## M2 实施前约定

按[路线图](../ROADMAP.md)逐段交付。先固定[手算表](m2-oracle.md)，再实现身份索引、双向选择、表达式、清单与批量入口，最后独立比对。旧结构体字面量、错误类别、单空间清单与输出都保留。新快照用一项显式声明承诺涵盖所有相关 Pod 和所列命名空间的全部策略。每个空间都要有对象，全部 Namespace 和 Pod 均要提供已知标签。缺失对象或未知集合一律停止，已知空集合不等于未知。采用比逐查询推断更保守的整批约束。

核对 [NetworkPolicyPeer](https://github.com/kubernetes/api/blob/v0.34.0/networking/v1/types.go#L191-L216) 和 [peer 校验](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/apis/networking/validation/validation.go#L107-L134)。未提供 namespaceSelector 且提供 podSelector 时仅限策略所在空间，两者都省略的 peer 非法。按 [Namespace 默认值](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/apis/core/v1/defaults.go#L329-L342) 为已知标签补充 kubernetes.io/metadata.name，冲突视为输入矛盾，不改原映射。按 [LabelSelector 校验](https://github.com/kubernetes/apimachinery/blob/v0.34.0/pkg/apis/meta/v1/validation/validation.go#L62-L101) 检查每项，再按 [Requirement.Matches](https://github.com/kubernetes/apimachinery/blob/v0.34.0/pkg/labels/selector.go#L235-L263) 求交。标签已知时缺键满足 NotIn 和 DoesNotExist。

当 red 的 labels 为 {} 时，命名空间条件 kubernetes.io/metadata.name In [red] 成立，DoesNotExist 不成立。labels 缺失时两种查询均为 INCOMPLETE。将该名称标签伪填为 blue 则 INVALID。

### M2 索引与证据

用命名空间名索引标签、Pod 表和策略表。表内按资源名称去重，策略按插入顺序遍历。仅在系统名称标签缺失时复制 Namespace 标签。同一批内按完整 Pod 身份分别缓存出站、入站的选中策略，端口和对端逐次匹配。新旧接口共用 TCP 判断和规则级证据，策略位置加方向及规则下标定位到 YAML。未命中原因区分对端、端口、两者，不追踪单个子表达式。

### M2 表达式审查补充

对无 k、k 为空串、k=x 三种情况，In [z,x] 仅最后一种命中，NotIn [z,x] 仅前两种命中。同键 Exists 和 DoesNotExist 求交时三种均不命中。保留每项要求和原下标，查找 values 时检查整个成员集合。

### M2 清单、批量与矩阵

`parse_cluster` 与旧入口共用文档和规则解码。旧入口先拒绝超出原范围的选择器和命名空间，再投影到旧类型。新入口的 YAML 对象可以任意排列，求值时先建 Namespace 索引，再解析引用。未声明完整时不求值，未找到对象为 Incomplete，非法名称、重复或语法错误为 Invalid，超出模型的条件为 Unsupported。解析和求值区分开，调用方可编辑快照，下一次求值重建全部索引。

YAML 0.0.10 将裸空节点与小写 null 合并，还会将 Null 和 NULL 解码为字符串。第一遍处理事件，只为有差异的裸标量保留文档号及键、下标组成的路径。第二遍由公开加载器检查重复键，再按路径恢复差异。映射或数组结束时才推进上级位置，不按字符或字节偏移改写文本。每个修正节点最多经过 64 层。空文档跳过但计入编号，字段没有填写值时保留形状错误，显式空值仅在相应可选字段按省略处理。与某些 Kubernetes 解码路径相比，根空值和标签映射中单个空值的处理更严格。

两条入口都在类型转换前检查歧义数字。[Kubernetes 使用的 YAML v2](https://github.com/kubernetes/kubernetes/blob/v1.34.0/vendor/go.yaml.in/yaml/v2/resolve.go#L150-L170) 解析前移除下划线，[映射键转换](https://github.com/kubernetes/kubernetes/blob/v1.34.0/vendor/sigs.k8s.io/yaml/yaml.go#L205-L236) 会将数字键转为字符串。裸 `1__2` 可能因此命中 `"12"`，而 MoonBit YAML 库可能保留原串。统一拒绝此类拼写，保留引号中的字面值和两端一致的十进制写法。

前导零守卫检查去下划线后的数值形状，覆盖十进制、指数、八进制、十六进制以及 [YAML v2 的二进制补充分支](https://github.com/kubernetes/kubernetes/blob/v1.34.0/vendor/go.yaml.in/yaml/v2/resolve.go#L172-L186)。例如 `0_b_1` 可能被转成键 `"1"`。另检查 MoonBit YAML 0.0.10 去除小写前缀后的整数解析，防止 `0x0x1bb` 等字符串变成 443。只把未引用的映射键 `<<` 当作合并键，普通值仍按字段规则检查。

`evaluate_scoped_many` 按输入三元组顺序产生只读裁决。矩阵以 64 位整数计算 n × (n − 1)，超出 Int32 数组长度时返回 Unsupported。按 Pod 顺序预解析端点，按源、目的顺序逐格生成 MatrixCell，跳过对角线。零个或一个 Pod 时矩阵为空，仍需校验快照和端口。只有完全成功才输出，内存占用随格数与每格保留的证据增长。不会自动拆批。

### M2 独立验证

旧夹具使用单空间入口时不依赖命名空间标签。切换到矩阵接口后，原样输入缺少 Namespace 标签，应停止并指向 doc[1].metadata.labels。确认已知为空并补写空映射后，3 个 Pod 在一个端口产生 6 格。双空间夹具的 4 个 Pod 产生 12 格，包括跨空间同名的有向对。

以[手算表](m2-oracle.md)为主。另用 [MoonBit 模型](../m2_model_test.mbt) 将 Pod 编号为 A–D，直接列出 6 条策略的主体成员、每条规则的对端成员和数字端口。枚举所有策略子集和正反顺序，无需读取实际标签、匹配函数或 PortRange。逐格验证两侧的策略名、位置、匹配和失败原因。单调性仅要求已隔离且已获准的方向在新增一条策略后仍获准，原本未隔离时新增策略可能导致拒绝。独立工具只核对最终布尔值。

## M1 先确定答案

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
