# Moon-Netpol 路线图

[设计与验收表](docs/design.md) 和 [M2 手算预期](docs/m2-oracle.md) 是分阶段的依据。M1.2 对应 0.1.0。M2.1–M2.5 已随 [Mooncakes 0.2.0](https://mooncakes.io/docs/Dieci-Faust/moon_netpol) 发布，支持跨命名空间分析，保留原有单空间接口。见[注册表复验](docs/development-log.md)。

| 阶段 | 范围 | 验收条件 |
|---|---|---|
| M1 · 首轮 | 注册表验证、单命名空间离线库、最小 YAML 与 CLI、三平台 CI 配置 | 结构化对象与附件矩阵吻合，策略换序、移除出站隔离、错误和未知条件回归通过。分别报告 Wasm、JS 及尚未运行的平台 |
| M1.1 · 核心打磨 | 只读证据、统一校验、逐规则未命中原因、批量求值 | [512 组组合](matrix_test.mbt)逐格核对两端与证据，批量和单查一致。记录双后端计时与校验开销，保留单查入口 |
| M1.2 · 首次发包 | 公共 API 兼容、校验优化、[固定版本离线对照](docs/comparison.md)、Mooncakes 0.1.0 | 单查与批量保留校验顺序，72 项与手写矩阵及外部工具逐项一致。三平台 CI、干净打包及独立消费者通过，发布后从注册表安装复测 |
| M2.1 · 快照 | 增量模型、完整性和身份校验 | 同名跨空间合法，同空间重复非法。未知、缺失、非法不产生裁决。保留 0.1.0 接口 |
| M2.2 · 作用域 | namespaceSelector 与双向隔离 | 同一 peer 交、多个 peer 并，按策略归属和方向隔离，全量核对命中和未命中证据 |
| M2.3 · 表达式 | 四种 LabelSelector 运算符 | 按上游缺键表核对已知空集、空值、非法 values、重复及冲突条件 |
| M2.4 · 使用入口 | YAML、单查、批量、有向矩阵 | 两种入口一致，原始文档位置和错误分类准确。缓存隔离，批量原子失败，旧 CLI 回归通过 |
| M2.5 · 验证 | 独立小域模型、变异和离线对照、分项基准 | 保留 512 组与 72 项，扩展 192 项跨空间及 96、48 项清单输入。分别报告差异、未知、未执行、性能和覆盖率。最终三方复核 |
| M2.6.1 · [指定查询双版比较 #3](https://github.com/Dieci-Faust/Moon-Netpol/issues/3) | 本地实现并复验，未发布。固定 Namespace、Pod 身份和有效标签，比较两版 NetworkPolicy | [12 对手算](docs/m2-6-1.md)各允许 8 项且增撤各一。分列单侧许可、隔离和证据，保留重复和原始位置。快照不同或批末失败无部分结果 |
| M2.6.2 · [全部 TCP 目的端口 #4](https://github.com/Dieci-Faust/Moon-Netpol/issues/4) | 第三轮本地实现并复验，未发布。固定双版快照，排除自身，按真实区间宽度计数 | [逐点手算基线](docs/m2-6-2.md)覆盖 786,420 项，验证单侧与最终变化、区间证据、预算及越界整批拒绝 |
| M3 · 地址条件 | 确定 IP 来源和观察点，评估用上游 IpRange 支持 ipBlock.except | 双栈、边界地址、例外与缺失地址均有手写预期，不凭标签虚构地址 |
| M4 · 扩展对照 | 在 M1.2 基础上，为后续已支持的条件增加共同子集与差异样本 | 报告一致、差异、不可比较和未知的样本及原因，单列维护成本 |

## M2.6.1 与 M2.6.2 本地验收

- [指定查询比较](comparison.mbt)与 `--compare` 保留查询顺序及重复项，已通过 [81 项状态组合](comparison_test.mbt)、[双空间清单](manifest/comparison_test.mbt)和[命令行回归](cmd/netpol/comparison_wbtest.mbt)。[第三轮补验](manifest/peer_variants_test.mbt)区分 west、仅留 Pod 和拆分 peer，并加入 green 反例。[离线对照](docs/comparison.md)分别验证单版 408 项与双版 400 个查询次。
- [全端口比较](tcp_comparison.mbt)与 `--compare-all` 按有向对输出带双版证据的闭区间。已通过[四组独立逐点穷举](manifest/all_tcp_test.mbt)、[上限与计数](tcp_limits_wbtest.mbt)及[真实 CLI 超限回归](.github/scripts/check-tcp-cli.py)。本机串行性能样本和未验证项见[专项验收](docs/m2-6-2.md)与[开发日志](docs/development-log.md)。

## 第四轮

第三轮源码回溯点为 `checkpoint-2027-01-01-r3`。M2.6.3 将三空间五 Pod 的 local、west、split 分别与基线比较，独立核对各 1,310,700 个 TCP 查询及完整双侧证据。新增与收回应为 1/1、2/1、2/0。再用规模阶梯定位代表、证据、区间和字节预算的截断点，验证 CLI 越界整批失败。保持原上限，暂不扩展地址条件或接入集群。

## 0.2.0 发布验收

- 第二轮外审 D2–D5 已补回归并通过本地三端验证。两条入口校验策略和 Namespace 元数据，纠正裸空扩展的错误分类、查询语法与查找次序，缩小对普通字符串的误拒。外部对照共 408 项，变异每端 33 项。D1 已将 README 和模块简介切换到跨命名空间分析，安装命令指向 0.2.0，兼容性检查仍以 0.1.0 为基线。
- 已补齐空文档、显式空值、日期与歧义字段回归。通过新旧入口对照保护单空间兼容性。新增表达式枚举、变异脚本、矩阵越界测试和分档基准，参考工具覆盖范围见[离线对照](docs/comparison.md)。
- [候选复核 #2](https://github.com/Dieci-Faust/Moon-Netpol/issues/2) 五项验收已通过，议题仍开放。[发布提交 1da9afb](https://github.com/Dieci-Faust/Moon-Netpol/commit/1da9afbffd9a45e6b4a19899bd7bebb631d7dc84) 的三平台 CI、外部对照、包文件完整性和干净包独立消费者均通过。三处中文简介一致，正式发布后在独立模块从注册表重装，并在三个后端验证新旧调用和三类错误。
- [后续计划 #1](https://github.com/Dieci-Faust/Moon-Netpol/issues/1) 中的固定快照双版比较、地址条件、业务要求与报告联动不纳入 0.2.0。
- 评估单空间与多空间实现共用更多逻辑、矩阵分块或流式输出。M3、NAT、命名端口、默认方向推导及更广的清单支持另行规划。当前不接在线集群、编辑器或网页，不自动发布。
