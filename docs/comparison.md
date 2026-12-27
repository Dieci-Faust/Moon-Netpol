# M1.2 离线对照

采用 [netpol-analyzer v1.4.4](https://github.com/np-guard/netpol-analyzer/tree/49264ddb8ecaa2012f78fe56c55adeb509af3bb7) 的 `cmd/netpolicy`。只对照同一命名空间内、不同普通 Pod 之间的 TCP 发起许可。每次仅向分析器提供一个临时目录，其中只有一份合成清单。没有集群访问、发包或 CNI 观测。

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

## 实测结果

2026-12-27 在 [Ubuntu 工作流](https://github.com/Dieci-Faust/Moon-Netpol/actions/runs/52069383779)使用提交 `f3377fc`、MoonBit JS release、Go 1.26.12 及 netpol-analyzer v1.4.4。两个程序与手写预期逐项一致，47 项允许、25 项拒绝。共同子集内差异 0 项，执行失败或不可比 0 项。未运行 Cyclonus 或集群探测。

## 从源码复现

在 [GitHub 仓库](https://github.com/Dieci-Faust/Moon-Netpol)根目录使用 MoonBit 和 Node.js。对照脚本仅随源码仓库提供，Mooncakes 包不包含 `.github/`。前两条命令仅核对本项目与手写预期。安装参考 CLI 和后续对照另需 Go 1.23 或更高版本。以下命令适用于 Bash。

```sh
moon build cmd/netpol --target js --release --deny-warn
node .github/scripts/compare.mjs --moon-only
bin=$(mktemp -d)
GOBIN="$bin" go install github.com/np-guard/netpol-analyzer/cmd/netpolicy@v1.4.4
node .github/scripts/compare.mjs "$bin/netpolicy"
```

[独立工作流](https://github.com/Dieci-Faust/Moon-Netpol/actions/workflows/compare.yml)只在夹具、脚本或该工作流变更时随推送执行，也可手动运行。常规构建、测试和库消费均不依赖 Go。脚本使用 `eval --dirpath`，显式传入两个命名空间。参考工具会为缺少状态的 Pod [填充地址](https://github.com/np-guard/netpol-analyzer/blob/v1.4.4/pkg/manifests/parser/k8sobj.go#L172-L195)，本对照不使用任何地址条件。

v1.4.4 的[目录扫描器](https://github.com/np-guard/netpol-analyzer/blob/v1.4.4/pkg/manifests/fsscanner/manifests.go#L15-L32)在成功时返回非 nil 的空错误列表。[求值入口](https://github.com/np-guard/netpol-analyzer/blob/v1.4.4/pkg/cli/evaluate.go#L73-L94)启用 `--fail` 时会因此跳过对象加载。脚本保留默认诊断，参考程序标准错误有内容、任一程序退出异常、裁决无法解析或与预期不符时均中止。
