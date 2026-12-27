# Moon-Netpol

用 MoonBit 离线判断同一命名空间内两个普通 Pod 能否按 NetworkPolicy 发起 TCP 连接。输出源出站、目的入站各自的隔离状态、选中策略和命中规则。当前只覆盖一张小型矩阵，不连接集群。

## 运行示例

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

**仅当确认相关 Pod 和该命名空间的全部 NetworkPolicy 都已提供时，才传 `--complete`。** 工具无法自行证明快照完整。未声明时不输出裁决。一条查询信息不足时整张示例矩阵停止输出。

| 退出码 | 含义 | 例子 |
|---:|---|---|
| 0 | 得到 ALLOW 或 DENY | 确定拒绝属于有效分析结果 |
| 2 | INVALID | 文件读取失败、非法 YAML、重复名称、端口越界 |
| 3 | UNSUPPORTED | 命名端口、未建模的选择器、隐式方向 |
| 4 | INCOMPLETE | 未声明完整、查无 Pod、查询端标签未知 |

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

Wasm 和 JS 运行示例不需要原生 C 工具链。依赖已就绪后可用 `moon run cmd/netpol --frozen --target wasm -- fixtures/policies.yaml --complete` 离线运行。Moon-Netpol 尚未发布到 Mooncakes，无需获取 Moon-Fwcheck 源码。

## 输入约定

- 以 Kubernetes v1.34.0 的 `networking.k8s.io/v1` 为基准。清单使用 UTF-8 多文档 YAML，支持 v1 Pod、可选的 v1 Namespace 和 NetworkPolicy。Pod 与策略均须显式填写相同的 `metadata.namespace`。
- 查询端的 `metadata.labels: {}` 表示已知空标签。省略标签按信息未知处理。仅接受字符串标签，易歧义的字符串请加引号。支持空选择器和 `podSelector.matchLabels`。策略顶层省略 `podSelector` 按空选择器处理。
- 策略须有非空 `policyTypes`。支持 ingress/from、egress/to 和 TCP 数字端口 1–65535。协议省略时按 TCP。方向规则列表省略或为空时不贡献允许。单条规则中的 peer 或 ports 列表省略或为空时，该条件不限。
- 跨命名空间、`namespaceSelector`、`matchExpressions`、`ipBlock`、`endPort`、命名端口、其他协议、Pod 自身通信及 `hostNetwork: true` 暂不支持。发现无法解释的策略时停止分析整个清单。
- YAML 解析使用 [moonbit-community/yaml 0.0.10](https://github.com/moonbit-community/yaml.mbt)（MIT）。限制锚点、别名、标签标记、合并键、歧义标量和超过 64 层的嵌套。只校验与本模型有关的字段，不覆盖 Kubernetes API Server 的完整校验。
- 假定底层网络可达且 CNI 执行标准策略。结果只描述发起连接的策略许可，无法证明端口在监听、Service 转发正确或网络实际可达。

## 库与交接

根包 `Dieci-Faust/moon_netpol` 的 [evaluate](pkg.generated.mbti) 接收结构化快照，返回带两侧证据的 Decision，失败时抛出带位置和原因的 Problem。[manifest.parse](manifest/pkg.generated.mbti) 可将 YAML 转为快照。结构化调用方负责提供已归一化的同命名空间对象。调用示例见 [结构化测试](policy_test.mbt) 和 [文件测试](manifest/manifest_test.mbt)。

[架构、规范与手写矩阵](docs/design.md) · [路线图](ROADMAP.md) · [开发日志](docs/development-log.md) · [接手说明](agent.md) · [三平台 CI](.github/workflows/ci.yml)

## 许可证

Moon-Netpol 采用 [MIT 许可证](LICENSE)。第三方依赖各自遵循其原有许可证，详见[依赖与设计取舍](docs/design.md)。
