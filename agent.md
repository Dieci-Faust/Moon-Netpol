# Moon-Netpol 接手说明

先读 [README](README.md)、[设计与验收表](docs/design.md)、[路线图](ROADMAP.md) 和 [开发日志](docs/development-log.md)。[独立仓库](https://github.com/Dieci-Faust/Moon-Netpol) 采用 [MIT 许可证](LICENSE)，当前处于 M1.1，下一阶段需要另行决定。

## 边界

- 核心算法、语义与关键测试用 MoonBit。根包 model.mbt、validation.mbt、policy.mbt 实现结构化模型、校验与双向求值。manifest/ 负责 YAML 和诊断，根包与 manifest 共用本仓 internal/syntax 的名称和标签检查。cmd/netpol/ 只处理参数、离线文件和输出。
- 证据保持只读，每条规则必须有且只有一次命中或未命中记录。批量索引仅限一次调用，复用选择结果时必须区分方向和 Pod。修改求值逻辑后复核 matrix_test.mbt，性能对照见 evaluate_bench_test.mbt。
- 仅从 Mooncakes 引用 `Dieci-Faust/moon_fwcheck@0.3.0` 的公开根包。禁止导入上游 internal、路径替代、复制主仓源码、依赖另一个配套仓或修改主仓。新增上游需求先记录最小签名、用例和兼容性。检查 [生成的接口](pkg.generated.mbti)，不要手改生成文件。
- 保留显式快照完整性、同方向并集、两端交集、全部选中策略及命中位置。未知、无效和不支持要说明位置与原因，不能变成确定裁决。保留 YAML 防截断、空键和歧义值回归。
- 仅用附件或自建合成数据。不得读取主机规则、集群凭据，不能修改网络、集群或主动发包。无明确授权不推送、打标签、发布或向外发送材料。

## 变更检查

1. 先记录手写预期和失败样例，再写结构化测试，最后接清单。不要用实现输出反填预期。
2. 在仓库根目录执行 `moon tree --json`，核对直接依赖均来自 registry，版本与 moon.mod 一致。索引缺失时先 `moon update`。
3. 执行 `moon fmt`，按 README 分别检查、构建和测试 wasm 与 js。执行 `moon info --target js` 审核生成接口。两端都跑完整矩阵、单查询和省略 `--complete` 的失败样例。原生安装另需 C 工具链。
4. 更新开发日志，注明环境、实际运行范围、缺口和假设。跨后端一致不能代替外部对照或集群实测。
5. 重要阶段提交前请独立子智能体审核，记录发现、修复和复测。提交前检查 `git diff --cached --check` 和暂存文件列表。不要提交构建产物、缓存、个人路径或凭据。
