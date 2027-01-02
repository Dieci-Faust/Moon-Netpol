# M3.1 双栈 ipBlock.except 专项交接

在源码根目录运行 `moon -C examples/ipblock run . --target wasm`，输出[九行预期](expected.txt)。可换为 `js` 或 `native`。这是一个带固定合成输入的独立可执行模块。修改样例时，在 [main.mbt](main.mbt) 中显式填写两处观察记录、父块和例外。它不接受清单，也不需要集群凭据。根模块的 `moon test` 不会运行本目录的[白盒回归](ipblock_wbtest.mbt)。

## 一条查询的两处记录

| [输入](model.mbt) | 谁在检查 | 取什么值 |
|---|---|---|
| `Ingress` | 目的侧入站策略的 `from` | `ingress_source`，该处所见源 IP |
| `Egress` | 源侧出站策略的 `to` | `egress_destination`，该处所见目的 IP |

两项记录都由调用者给出，各表示同一有向查询在相应观察点看到的一个对端。缺值用 `None`。标签和身份不能确定地址，另一处记录不能补值。若不能确定观察点或应选哪一个地址，就让该项缺失。此处不处理地址池、多地址选择或多条查询的地址绑定。

[判断过程](ipblock.mbt)只使用 [moon.mod](moon.mod) 中 `Dieci-Faust/moon_fwcheck@0.3.0` 的公开根包。依次用 `Ipv4Cidr` 或 `Ipv6Cidr` 解析，显式检查斜线和网络起点，避免把裸地址当成块或把主机地址静默掩码。用 `IpAddr` 解析单点，两端取相同值构造 `IpRange`。分别用 `same_family`、区间相等性和 `contains` 核对同族、真子集及闭区间成员资格。IPv4 映射 IPv6 保持 IPv6。没有复制上游实现。

按以下顺序解释[手算与反例](../../docs/design.md#m31-对端地址条件)。

1. 先校验父块，再按输入顺序验证例外。父块非法为 `INVALID cidr`。例外非法、异族、等于父块或不完全包含于父块，分别报 `INVALID except[i]` 加 `invalid-network`、`wrong-family`、`equal-parent` 或 `not-contained`。下标从 0 开始。返回首个错误。块合法之前不作单点判断。
2. 只看所选方向。缺记录为 `INCOMPLETE`，给了空串、带前缀的地址或其他坏地址为 `INVALID`。这两类都指明字段，都不能作布尔裁决。
3. 合法单点与父块异族为 `MISS family`，同族但块外为 `MISS outside`。其余点减去所有例外并集，落入例外时用 `MISS except[i]` 给出首个命中的下标，剩下的点为 `MATCH`。重复和嵌套例外不叠加扣除。

每行只描述这个地址条件。示例中的错误行也是独立用例，进程正常结束。不能据此推出整条规则、双向策略或最终许可，更不能推断真实 SNAT、DNAT 的先后、CNI 行为或集群路径。根库与 CLI 仍拒绝非空 ipBlock。

## 逐行复算

| 行 | 计算 |
|---|---|
| 1–2 | `192.0.2.0/29` 的末字节为 0–7。减去 .2/31 和 .6/32，剩 0、1、4、5、7。入站源 .1 命中，出站目的 .2 被第 0 项排除 |
| 3–4 | `2001:db8::/125` 最低三位也为 0–7。减去 ::2/127 和 ::6/128，入站源 ::6 被第 1 项排除，出站目的 ::7 仍在闭区间内 |
| 5–6 | .8 在 IPv4 父块末端之外。.1 与 IPv6 父块异族。两项均有确定的未命中原因 |
| 7–8 | 即使 /0，源地址缺失仍为 INCOMPLETE。目的地址含两个 `::`，为 INVALID |
| 9 | .2 落入第 0 项。但第二个例外 .8/32 越界，整块无效，不得提前返回 MISS |

另测 /0 两端及端点例外、/32 和 /128、跨 IPv6 高低 64 位的相邻点、点分尾部与等值写法、前导零、超长前缀、同块和更宽例外、坏尾项、互换方向及缺值。新增输入应先独立计算预期，勿用程序输出更新答案。

## 持续集成

[三平台工作流](../../.github/workflows/ci.yml)的 `Exercise the standalone ipBlock example` 在 `examples/ipblock` 内单独执行。它检查模块未加入工作区，唯一依赖来自注册表且为 `Dieci-Faust/moon_fwcheck@0.3.0`。格式检查后，分别对 Wasm、JS 执行严格检查和测试，再用 `diff -u` 将每端的发布构建输出与 [expected.txt](expected.txt) 比较，包括行序及末尾换行。最后重新生成 JS 接口并检查差异。根模块打包步骤继续排除两个示例。

2027-01-01 UTC，Windows 本地使用 RC1 和 Node 24 复跑了新增步骤。两端各通过 9 组，输出均为 581 字节。Native 仍按下节在本地验证。托管三平台结果须在获准推送后按提交核对。

## 在新副本复跑

在源码根目录用 PowerShell 7.3 以上，预先配置 RC1 `1.0.0-rc1+3c0520448`、Node 24、Python 3、Native C 编译器和注册表缓存。以下命令复制当前源码，包含未跟踪的文件。新副本中的 Git 边界使打包器不会继承外层对 `_build` 的忽略规则。根模块和示例分开检查。旧 Playgrounds 示例另按[原手册](../playgrounds/README.md)复核。

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Get-Location).Path
$copy = Join-Path $root ('_build/m31-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path "$copy/_build/tmp" | Out-Null
git ls-files --cached --others --exclude-standard | ForEach-Object {
    $dest = Join-Path $copy $_
    New-Item -ItemType Directory -Force -Path (Split-Path $dest) | Out-Null
    Copy-Item -LiteralPath $_ -Destination $dest
}
git init --quiet $copy
$env:TMPDIR = $env:TMP = $env:TEMP = "$copy/_build/tmp"
Set-Location -LiteralPath $copy
moon version --all
node -v
python --version
$sample = 'examples/ipblock'
$want = Get-Content "$sample/expected.txt" -Encoding utf8
foreach ($module in '.', $sample) {
    moon -C $module tree --json
    moon -C $module fmt --check
    moon -C $module check --deny-warn
    foreach ($t in 'wasm','js','native') {
        $flags = @('--target', $t, '--deny-warn', '--frozen')
        moon -C $module check @flags
        foreach ($mode in 'debug','release') {
            if ($mode -eq 'release') { $flags += '--release' }
            moon -C $module build @flags
            moon -C $module test @flags
            if ($module -eq $sample) {
                $got = moon -C $sample run . @flags
                if ($got.Count -ne 9 -or ($got -join "`n") -cne ($want -join "`n")) {
                    throw "样例输出变化 $t $mode"
                }
            }
        }
    }
    moon -C $module info --target js
}
moon -C examples/playgrounds info --target js
git -C $root ls-files --cached --others --exclude-standard -- '*.mbti' | ForEach-Object {
    if ((Get-FileHash $_).Hash -ne (Get-FileHash "$root/$_").Hash) { throw "接口变化 $_" }
}
python -X utf8 .github/scripts/check-tcp-cli.py wasm js native
node .github/scripts/mutations.mjs
moon package --list --frozen
python -X utf8 .github/scripts/check-consumer.py
Set-Location -LiteralPath $root
```

检查依赖树时，除当前模块外应均来自 registry。样例只应有一条依赖。第七轮验收时根模块仍标 0.2.0，本地 ZIP 与注册表同号发布件不同。当前 0.3.0 根模块的联调见[候选验收](../../docs/design.md#030-候选验收)，本样例仍固定主包 0.3.0，须在临时工作区外单独验证。[examples/.moonignore](../.moonignore) 排除两个示例。包清单须与第六轮的 68 个成员同名，不能含示例代码或缓存。完整、摘要和定位共享原有计算预算，各按所选输出检查 4 MiB。若将不同副本的错误输出按字节比较，非法 UTF-8 诊断会回显文件路径，应给两侧同一个文件重放。

## 本地验收

2027-01-01 UTC，Windows x64。基线 `af6d038`。三端调试和发布各 9/9，九行输出 Wasm、JS 各 581 字节 LF，Windows Native 590 字节 CRLF。原根模块六组各 109/109。每端 163 次进程测试中，16 份完整报告、23 份摘要和 27 份定位逐字节相同。额外将合法块分别放入旧入口入站和跨空间出站清单，三端各 8 对拒绝与基线一致。生产预算、接口和包边界未变。

补验的 1,238 个合成点由 Python 标准库独立生成，覆盖两族 162 种前缀长度。两方向逐点与 MoonBit 原型核对。独立只读复核及失败记录见[开发日志](../../docs/development-log.md)。以上不涉及线上集群、真实路径或托管 CI。
