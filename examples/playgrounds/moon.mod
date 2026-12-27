name = "example/netpol_playgrounds"

version = "0.1.0"

description = "用两套公开接口并列展示合成查询的 NetworkPolicy 判定和 iptables 追踪。"

preferred_target = "wasm"

import {
  "Dieci-Faust/moon_netpol@0.1.0",
  "Dieci-Faust/fwcheck_vscode@0.1.0",
  "moonbitlang/x@0.5.10",
}
