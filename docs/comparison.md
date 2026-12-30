# NetworkPolicy 离线对照

采用 [netpol-analyzer v1.4.4](https://github.com/np-guard/netpol-analyzer/tree/49264ddb8ecaa2012f78fe56c55adeb509af3bb7) 的 `cmd/netpolicy`。M1.2 验证单空间，M2 另验证双空间内不同普通 Pod 的 TCP 发起许可。每次仅向分析器提供一个临时目录，其中只有一份合成清单。没有集群访问、发包或 CNI 观测。

## 手写预期

[原始清单](../fixtures/policies.yaml)有 7 个文档。每格先列 TCP 443，再列 TCP 80。A 代表 ALLOW，D 代表 DENY。每行都从原始清单独立变化。

| 场景 | web → api | batch → api | api → web | api → batch | web → batch | batch → web |
|---|---|---|---|---|---|---|
| 原始 | AD | DD | AA | AA | AA | DD |
| 交换第 5、6 份入站策略 | AD | DD | AA | AA | AA | DD |
| 删除第 7 份出站隔离 | AD | AD | AA | AA | AA | AA |
| 将第 7 份出站改为仅允许到 api 的 TCP 80 | AD | DD | AA | AA | AA | DD |
| 将第 7 份出站改为仅允许到 api 的 TCP 443 | AD | AD | AA | AA | AA | DD |
| 增加选中 api 的入站策略，含一条空规则 | AA | DD | AA | AA | AA | DD |

共 72 项，预期 47 允许、25 拒绝。第四行与第一行的最终结果相同，但第四行 batch → api 的 TCP 80 由出站允许、入站拒绝，TCP 443 则相反。第五行仅允许到 api 的 443，访问 web 仍因出站被拒绝。最后一行的空规则只影响入站，不能解除 batch 的出站隔离。

只认两个程序成功返回且可明确识别的裁决。执行错误、缺失对象和无法解析的输出不能计作拒绝。工具的布尔结果不能验证 Moon-Netpol 的规则位置、未命中原因及错误分类。缺少完整性声明、标签未知、非法输入、未支持语义不纳入 72 项，单独用 MoonBit 测试。

### 审计后新增的手算输入

沿用双空间手算表，依次核对 red/p → red/q、red/p → blue/p、red/p → blue/q、red/q → blue/q、blue/p → blue/q。余下七对均为 AA。每行独立修改原夹具。

| 清单变化 | 前五对，先 443 后 80 | 允许数 |
|---|---|---:|
| 文档间及文件末尾加入空文档 | DD DD AD DD DD | 15 |
| blue/gate 只保留 `ingress: null` | DD DD DD DD DD | 14 |
| blue/gate 改为一条 from 与 ports 都显式为空值的规则 | DD DD AD AA AA | 19 |
| 仅 red/p 增加裸日期标签，red/gate 用双引号日期选择它 | DD DD AD DD DD | 15 |

这 96 项预期为 63 允许、33 拒绝。末行若误将日期改写导致选不中 red/p，前两对会错误放行。保持最初 72 项、192 项的计数独立。

### 第二轮审计的手算输入

再加两份合法清单，沿用上表端点与顺序。每份都给 red/p 增加字符串注解 `"<<"`，给 red/gate 增加与被选 Pod 无关的策略标签 `role: api`。后七对均为 AA。

| 清单变化 | 前五对，先 443 后 80 | 允许数 |
|---|---|---:|
| 仅把 red/p 的角色改成裸 `0123abc`，red/gate 改用同名带引号的字符串选中它。blue/gate 仍只允许 client | DD DD DD DD DD | 14 |
| red/p 保持 client，mark 改为裸 `0_abc`，red/gate 改用带引号的 mark 值选中它 | DD DD AD DD DD | 15 |

新组 48 项应有 29 允许、19 拒绝。若策略自身的标签参与被选 Pod 的匹配，前两对可能错误放行。非法元数据与歧义数字由本地回归核对，不纳入共同范围。

## 实测结果

2026-12-27 在 [Ubuntu 工作流](https://github.com/Dieci-Faust/Moon-Netpol/actions/runs/52069383779)使用提交 `f3377fc`、MoonBit JS release、Go 1.26.12 及 netpol-analyzer v1.4.4。两个程序与手写预期逐项一致，47 项允许、25 项拒绝。共同子集内差异 0 项，执行失败或不可比 0 项。未运行 Cyclonus 或集群探测。

### M2 新增 192 项

[双空间清单](../fixtures/cross.yaml)的 8 组变体分别核对 4 个 Pod 间的 12 个有向对，每对检查 443、80 两个端口。[手算预期](m2-oracle.md)在实现前独立编写。2026-12-29 在 Windows x64 使用 MoonBit JS release、Go 1.27.5 编译的 netpol-analyzer v1.4.4 重跑。Go 模块校验值为 `h1:ut8Cg4/uqsqrskwIEDLTYNOISatxX60/gqQNyUC/UPo=`。工具间共同范围不依赖地址或集群状态。

| 组别 | 允许 | 拒绝 | 差异 | 未知或执行失败 |
|---|---:|---:|---:|---:|
| 单空间 | 47 | 25 | 0 | 0 |
| 双空间 | 124 | 68 | 0 | 0 |

前两组 264 项均与两套实现及手算吻合。审计后按上表新增 96 项，实际 63 允许、33 拒绝。三组合计 360 项，234 允许、126 拒绝，差异、未知及执行失败均为 0。参考工具依赖的 apimachinery 是 v0.32.1，项目语义依据仍为 v0.34.0。缺失标签集、缺少完整声明、错误分类、逐条证据和不支持的语义没有可直接比较的等价输出，单列在 MoonBit 与 CLI 回归中，不并入分母。

第二轮审计后再次执行四组。新增 48 项实际 29 允许、19 拒绝。合计 408 项中 263 允许、145 拒绝，与独立手算及参考工具均一致，差异、未知和执行失败各 0。

## 从源码复现

在 [GitHub 仓库](https://github.com/Dieci-Faust/Moon-Netpol)根目录使用 MoonBit 和 Node.js。对照脚本仅随源码仓库提供，Mooncakes 包不包含 `.github/`。前两条命令仅核对本项目与手写预期。安装参考 CLI 和后续对照另需 Go 1.23 或更高版本。以下命令适用于 Bash。

```sh
moon build cmd/netpol --target js --release --deny-warn
node .github/scripts/compare.mjs --moon-only
bin=$(mktemp -d)
GOBIN="$bin" go install github.com/np-guard/netpol-analyzer/cmd/netpolicy@v1.4.4
node .github/scripts/compare.mjs "$bin/netpolicy"
```

[独立工作流](../.github/workflows/compare.yml)配置为核心源码、依赖声明、夹具、脚本或该工作流变更时随推送与拉取请求执行，也可手动运行。常规构建、测试和库消费均不依赖 Go。脚本使用 `eval --dirpath`，显式传入两个命名空间。参考工具会为缺少状态的 Pod [填充地址](https://github.com/np-guard/netpol-analyzer/blob/v1.4.4/pkg/manifests/parser/k8sobj.go#L172-L195)，本对照不使用任何地址条件。

v1.4.4 的[目录扫描器](https://github.com/np-guard/netpol-analyzer/blob/v1.4.4/pkg/manifests/fsscanner/manifests.go#L15-L32)在成功时返回非 nil 的空错误列表。[求值入口](https://github.com/np-guard/netpol-analyzer/blob/v1.4.4/pkg/cli/evaluate.go#L73-L94)启用 `--fail` 时会因此跳过对象加载。脚本保留默认诊断，参考程序标准错误有内容、任一程序退出异常、裁决无法解析或与预期不符时均中止。
