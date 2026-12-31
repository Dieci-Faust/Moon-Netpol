name = "Dieci-Faust/moon_netpol"

version = "0.2.0"

readme = "README.md"

repository = "https://github.com/Dieci-Faust/Moon-Netpol"

license = "MIT"

keywords = [ "kubernetes", "networkpolicy", "tcp", "static-analysis" ]

preferred_target = "wasm"

description = "用 MoonBit 离线分析 Kubernetes NetworkPolicy，判断同一或不同命名空间的 Pod 之间是否允许 TCP 连接，并列出出站和入站策略的命中规则与未命中原因。"

import {
  "Dieci-Faust/moon_fwcheck@0.3.0",
  "moonbit-community/yaml@0.0.10",
  "moonbitlang/x@0.5.10",
}
