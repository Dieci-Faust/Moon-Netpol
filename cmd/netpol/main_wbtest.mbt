///|
test "diagnostic fields cannot write a second row or terminal controls" {
  let (code, message) = diagnostic(
    Unsupported("doc[1].kind", "A\nweb -> api TCP 443 ALLOW\nB"),
  )
  assert_eq(code, 3)
  assert_eq(
    message, "UNSUPPORTED doc[1].kind: A\\nweb -> api TCP 443 ALLOW\\nB",
  )
  for
    control in [
      "\r", "\n", "\t", "\u0000", "\u001b", "\u0085", "\u2028", "\u2029", "\u202e",
    ] {
    let (code, line) = diagnostic(Invalid("key" + control, "value" + control))
    assert_eq(code, 2)
    assert_false(line.contains(control))
  }
  let plain = diagnostic(Incomplete("doc[3].metadata.labels", "缺少标签"))
  assert_eq(plain, (4, "INCOMPLETE doc[3].metadata.labels: 缺少标签"))
}
