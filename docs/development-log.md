# 开发日志

## 2026-12-27 · GitHub 公开仓库与 MIT 许可

按项目所有者要求，以 [Dieci-Faust/Moon-Netpol](https://github.com/Dieci-Faust/Moon-Netpol) 为独立仓库，默认分支为 `main`。在根目录添加 MIT 许可证，同步 moon.mod 的仓库地址和许可标识，补充 README 克隆步骤。第三方依赖保留原许可。此次仅公开源代码，不创建发行版或发布 Mooncakes 包。远端测试记录见 [GitHub Actions](https://github.com/Dieci-Faust/Moon-Netpol/actions/workflows/ci.yml)。

## 2026-12-27 · M1 单命名空间首轮

### 起点和依赖证据

在空目录初始化本地 main 分支。按顺序阅读启动包的 START-HERE.md、[生态约定](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/647faa3f88667149d45aecb4e528a66965894641/docs/ecosystem.md) 和 [v0.3.0 公开接口](https://github.com/Dieci-Faust/Moon-Fwcheck/blob/00229a37fce219b64696ff517eae9aab92919b41/pkg.generated.mbti)。核对 Kubernetes 概念、v1.34.0 API、校验与默认值，审查两个开源分析器并对比 YAML 解析包。依据与取舍见 [设计文档](design.md)。

在附件独立的 `probe/` 原样执行以下命令。该模块保留在附件中，新仓运行无需它。

| 命令 | Windows 实测 |
|---|---|
| `moon tree --json` | scratch/fwcheck_probe → Dieci-Faust/moon_fwcheck 0.3.0，source.kind 为 registry |
| `moon check --target wasm --deny-warn` | 通过 |
| `moon test --target wasm` | 1/1，含双栈 CIDR、PortSet、MatchSpace 的 TCP/UDP 匹配 |
| `moon test --target js` | 1/1，同一组断言 |

独立模块中执行 `moon add Dieci-Faust/moon_fwcheck@0.3.0`。注册表根包的接口与附件忽略行尾差异后一致。再次检查依赖树，另外两项为 moonbit-community/yaml 0.0.10、moonbitlang/x 0.5.10，三项均来自 registry。无本地替换、上游 internal 导入或配套仓依赖。清单原样复制，SHA-256 为 `3577956590378bf86d83309e4bd25a3dcdbb677dfb4e0462fe7cf8828e2767d7`。

### 实现和独立审核

- 先手写三项查询和移除隔离、交换顺序两种变体，随后实现根包并通过 5 项结构化测试，再接 YAML、CLI 和清单回归。逻辑与测试均用 MoonBit。
- 提交前由独立子智能体审核。实测发现 YAML 包会把原始 NUL 当文件末尾，可能漏读最后一条出站隔离策略。空映射键可能被丢弃，令选择器意外全选。未加引号的 Null 和 NULL 存在歧义。
- 在解析前检查控制字符，在 YAML 事件层区分映射键和值，拒绝空键和歧义标量，保留合法空标签值。补标签校验、两条同时命中和错误定位测试。复核者在重建后的 Wasm、JS 各做 11 组检查，相关问题均已修复。
- 按 [v1.34.0 policyTypes 校验](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/apis/networking/validation/validation.go#L177-L188) 处理最多两个方向项，重复方向只算一次。独立复核者另验两端重复方向、超长列表和提交范围，未发现首轮阻塞。

### 复现与证据边界

Windows x64，moon 0.1.20261126，moonc v1.0.0-rc1+3c0520448，Node.js v26.13.0。用仅导出暂存文件的独立目录复建，未复制 .mooncakes 或构建目录，使用本机 Mooncakes 注册表缓存。执行方式见 [README](../README.md)。

| 项目 | 本机结果 |
|---|---|
| Wasm | 严格检查、发布模式构建通过，16/16 测试通过，冻结依赖运行三项矩阵符合预期 |
| JS | 严格检查、发布模式构建通过，16/16 测试通过，冻结依赖运行三项矩阵符合预期 |
| Windows Native | 初次安装时找不到 C 编译器。仅在当前进程启用本机 MSVC 14.44 后本地安装成功，原生测试 16/16，执行 netpol.exe 验证查询 |
| CLI | 三个后端各通过 6 组检查，覆盖非法端口、命名端口、缺少完整性声明、对象缺失、确定拒绝及改为允许。校验退出码和原因，异常时无裁决 |
| CI | 配置 Ubuntu、Windows、macOS 与 Node 24。验证工作流 YAML、安装脚本语法，在 Windows Git Bash 执行依赖、格式、双后端检查/构建/测试、接口差异及 CLI 断言通过 |

跨后端使用相同求值逻辑。未运行远程 Actions、Linux 或 macOS，未运行 Cyclonus 或 netpol-analyzer，未接触集群或实测 CNI。没有修改 Moon-Fwcheck、配置远程仓、推送、打标签或发布。模块版本 0.1.0 为本地开发值。
