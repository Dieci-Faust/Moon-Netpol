///|
test "namespace, subdomain, qualified key and value boundaries" {
  let part = String::make(63, 'a')
  let prefix = part + "." + part + "." + part + "." + String::make(61, 'b')
  assert_true(@syntax.namespace_name(part))
  assert_false(@syntax.namespace_name(part + "b"))
  assert_false(@syntax.namespace_name("a.b"))
  assert_true(@syntax.subdomain(prefix))
  assert_false(@syntax.subdomain(prefix + "b"))
  assert_true(@syntax.label_key(prefix + "/" + part))
  assert_false(@syntax.label_key(prefix + "b/key"))
  assert_false(@syntax.label_key("org/" + part + "b"))
  assert_true(@syntax.label_value(""))
  assert_true(@syntax.label_value(part))
  assert_false(@syntax.label_value(part + "b"))
  assert_true(@syntax.label_key("example.org/Some_Label.1"))
  for
    bad in [
      "", "bad..prefix/key", "a./key", "/key", "org/", "x/y/z", "a/-x", "a/_", "a\n",
      "a\u0000", "中文",
    ] {
    assert_false(@syntax.label_key(bad), msg=bad)
  }
}
