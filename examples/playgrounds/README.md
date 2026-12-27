# Moon-Netpol 与 Playgrounds 联合示例

在 Moon-Netpol 源码仓库根目录执行以下命令。首次解析依赖需要 Mooncakes 索引，JS 后端另需 Node.js。

```sh
moon -C examples/playgrounds run . --target wasm
moon -C examples/playgrounds run . --target js
```

这是独立的 MoonBit 调用方。它通过 Mooncakes 同时使用 [moon_netpol 0.1.0](https://mooncakes.io/docs/Dieci-Faust/moon_netpol) 和 [fwcheck_vscode 0.1.0](https://mooncakes.io/docs/Dieci-Faust/fwcheck_vscode) 的公开接口，对应 [Playgrounds v0.9.0](https://github.com/Dieci-Faust/Moon-Fwcheck-Playgrounds/tree/v0.9.0/bridges/vscode)。示例不需要 VS Code，也不修改扩展。

## 手写预期

对[完整的合成清单](../../fixtures/policies.yaml)调用 `evaluate_many`。同一批查询通过显式地址表变成 TCP 五元组，再交给 `trace_batch` 追踪独立的 IPv4 `filter/INPUT` 规则。源端口固定为 49152，web、batch、api 分别对应 192.0.2.10、192.0.2.11 和 198.51.100.20。地址只用于演示，不从标签推断。同一批内，源和目的 Pod 共用一张地址表。允许重复查询同一个 Pod，若不同 Pod 映射到同一 IP，则在调用追踪引擎前整批报错。

| 查询 | NetworkPolicy | Playgrounds |
|---|---|---|
| web → api TCP 443 | ALLOW | 第 3 行 ACCEPT |
| web → api TCP 80 | DENY，入站拒绝 | 第 2 行默认 DROP |
| batch → api TCP 443 | DENY，出站拒绝 | 第 3 行 ACCEPT |
| web → batch TCP 443 | ALLOW，双方未隔离 | 第 4 行缺少入接口，未裁决 |

第三项中，iptables 的规则允许到 api 的 443，但 NetworkPolicy 隔离了 batch 的出站。第四项中，缺少入接口时无法确定是否命中。两列分别解释各自的输入，不能合并为实际可达性结论。这里没有模拟 CNI 如何实现 NetworkPolicy，也不读取主机规则或访问集群。

## 调用与复验

[main.mbt](main.mbt) 仅对仓库内的合成样例声明完整。每批 1–64 项，逐项核对返回的表、链和五元组。示例没有指定入接口、出接口或表序号，携带这些额外条件的追踪不能与原始查询配对。每一行绑定对应的查询、NetworkPolicy 裁决和 INPUT 结果，重复项按原顺序保留。输出中的行号取自 `stopSpan.line`，从 1 开始。缺少条件、规则文件不完整、推定默认放行均保留为 `UNKNOWN`。整批报错、响应数量或五元组不符时，示例以非零状态退出，不打印部分结果。

[测试](main_wbtest.mbt)按上表独立写出四个五元组，逐项核对地址、协议、端口和顺序。即使地址写错后仍然唯一，测试也会失败。测试还调用 `preview`，把只有默认 DROP 的旧版与上面的 INPUT 规则比较。只有第 1、3 项在 INPUT 上新增放行，第 3 项的 NetworkPolicy 仍然拒绝。该变化只属于两份 iptables 输入。

[四行预期输出](expected.txt)按上表手写。两个后端的测试均核对原顺序及重排、重复后的完整行。CI 还把 Wasm 和 JS 各自的实际终端输出与这个文件逐字节比较。

```sh
moon -C examples/playgrounds tree --json
moon -C examples/playgrounds test --target wasm --deny-warn
moon -C examples/playgrounds test --target js --deny-warn
```

此模块依赖注册表中的 Moon-Netpol 0.1.0，修改根目录的求值代码不会改变本示例使用的库版本。两个引擎共用 `Dieci-Faust/moon_fwcheck@0.3.0`，没有本地路径替换。根模块单独构建和发布，不包含示例及其依赖。
