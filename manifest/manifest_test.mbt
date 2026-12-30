///|
fn fixture() -> String raise {
  @fs.read_file_to_string("fixtures/policies.yaml").replace_all(
    old="\r\n",
    new="\n",
  )
}

///|
fn parse_error(text : String) -> @policy.Problem raise {
  @test.expect_error(() => @manifest.parse(text, complete=true))
}

///|
test "both profiles reject a bad destination before a missing source" {
  let text = fixture().replace(old="name: demo", new="name: demo\n  labels: {}")
  let old = @manifest.parse(text, complete=true)
  let scoped = @manifest.parse_cluster(text, complete=true)
  assert_true(
    @test.expect_error(() => @policy.evaluate(old, "missing", "Bad", 443))
    is Invalid("query.destination", _),
  )
  let query : @policy.ScopedQuery = {
    source: { namespace_name: "demo", name: "missing", },
    destination: { namespace_name: "demo", name: "Bad", },
    port: 443,
  }
  assert_true(
    @test.expect_error(() => @policy.evaluate_scoped(scoped, query))
    is Invalid("query.destination.name", _),
  )
}

///|
test "quoted merge text is ordinary data but a plain merge key is unsupported" {
  let text = fixture()
  for note in ["\"<<\"", "'<<'", "<<"] {
    let input = text.replace(
      old="name: web",
      new="name: web\n  annotations: {note: \{note}}",
    )
    let s = @manifest.parse(input, complete=true)
    assert_true(@policy.evaluate(s, "web", "api", 443).allowed())
  }
  let merged = text.replace(old="role: web", new="<<: {role: web}")
  assert_true(parse_error(merged) is Unsupported(_, _))
  let quoted = text.replace(old="role: web", new="\"<<\": web")
  assert_true(parse_error(quoted) is Invalid("doc[2].metadata.labels.<<", _))
}

///|
test "leading zero identifiers retain their spelling in labels and selectors" {
  let text = fixture()
  for
    token in [
      "0123abc", "00abc", "0_abc", "0xzz", "0b2", "0o8", "0x1g", "0o-team",
    ] {
    let changed = text.replace(old="role: web", new="role: \{token}")
    let one = @manifest.parse(changed, complete=true)
    assert_false(@policy.evaluate(one, "web", "api", 443).allowed(), msg=token)
    let both = changed.replace(old="role: web", new="role: \"\{token}\"")
    assert_true(
      @policy.evaluate(@manifest.parse(both, complete=true), "web", "api", 443).allowed(),
      msg=token,
    )
    let cross = cross_text()
      .replace(old="mark: \"\"", new="\{token}: seen")
      .replace(old="role: client}}", new="\"\{token}\": seen}}")
      .replace(old="port: 443", new="port: 80")
    let data = @manifest.parse_cluster(cross, complete=true)
    let decision = @policy.evaluate_scoped(data, cross_query())
    assert_false(decision.egress.allowed(), msg=token)
    assert_eq(decision.egress.selected[0].missed_rules, [PortMismatch(0)])
  }
}

///|
test "ambiguous leading zero scalars cannot change a selector or port" {
  let input = fixture()
  for
    token in [
      "0123", "00e3", "00.1e_2", "0x1b", "0X1B", "0_x_11", "0__b_-_1", "0b-1", "0b01",
      "0o7", "0_o_7", "0x+1", "0x0x1bb", "0o0o673", "0x+1bb", "0_b_1",
    ] {
    assert_true(
      parse_error(input.replace(old="role: web", new="\{token}: web"))
      is Unsupported(_, _),
      msg=token,
    )
    assert_true(
      parse_error(input.replace(old="port: 443", new="port: \{token}"))
      is Unsupported(_, _),
      msg=token,
    )
  }
  let ambiguous = cross_text()
    .replace(old="mark: \"\"", new="0_b_1: seen")
    .replace(old="role: client}}", new="\"1\": seen}}")
    .replace(old="port: 443", new="port: 80")
  assert_true(cluster_error(ambiguous) is Unsupported(_, _))
  let correct = ambiguous.replace(old="0_b_1", new="\"1\"")
  let data = @manifest.parse_cluster(correct, complete=true)
  assert_false(@policy.evaluate_scoped(data, cross_query()).allowed())
}

///|
test "invalid signs cannot become ordinary numeric ports" {
  let text = fixture()
  for n in ["++443", "++80", "++0_443", "\"++443\""] {
    assert_true(
      parse_error(text.replace(old="port: 443", new="port: " + n))
      is Invalid(_, _),
      msg=n,
    )
  }
}

///|
test "raw Unicode line separators cannot hide a port restriction in a comment" {
  let text = fixture().replace(
    old="    ports:\n    - protocol: TCP\n      port: 443",
    new="    # note\n    ports: [{port: 80}]",
  )
  let snapshot = @manifest.parse(text, complete=true)
  assert_false(@policy.evaluate(snapshot, "web", "api", 443).allowed())
  for sep in ["\u0085", "\u2028", "\u2029"] {
    let ambiguous = text.replace(old="# note\n", new="# note" + sep)
    assert_true(parse_error(ambiguous) is Unsupported(_, _))
  }
  for c in ["\u007f", "\u009f", "\ufffe", "\uffff"] {
    assert_true(
      parse_error(text.replace(old="# note", new="# note" + c)) is Invalid(_, _),
    )
  }
}

///|
test "a single initial BOM and CRLF preserve document positions and decisions" {
  let text = fixture()
  let plain = @manifest.parse(text, complete=true)
  let win = @manifest.parse(
    "\ufeff" + text.replace_all(old="\n", new="\r\n"),
    complete=true,
  )
  let queries : Array[@policy.Query] = [
    { source: "web", destination: "api", port: 443, },
    { source: "web", destination: "api", port: 80, },
    { source: "batch", destination: "api", port: 443, },
  ]
  assert_eq(
    @policy.evaluate_many(win, queries),
    @policy.evaluate_many(plain, queries),
  )
  let inside = text.replace(old="role: web", new="role: \"w\ufeffeb\"")
  assert_true(parse_error(inside) is Invalid("doc[2].metadata.labels.role", _))
}

///|
test "namespace diagnostics identify the exact field" {
  let text = fixture()
  let name = text.replace(old="name: demo", new="name: demo.bad")
  assert_true(parse_error(name) is Invalid("doc[1].metadata.name", _))
  let ns = text.replace(old="namespace: demo", new="namespace: demo.bad")
  assert_true(parse_error(ns) is Invalid("doc[2].metadata.namespace", _))
  let other = text.replace(old="namespace: demo", new="namespace: other")
  assert_true(parse_error(other) is Unsupported("doc[2].metadata.namespace", _))
  let missing = text.replace(old="  namespace: demo\n", new="")
  assert_true(
    parse_error(missing) is Incomplete("doc[2].metadata.namespace", _),
  )
}

///|
test "edits to a parsed policy report metadata.name on both query paths" {
  let snapshot = @manifest.parse(fixture(), complete=true)
  let queries : Array[@policy.Query] = [
    { source: "web", destination: "api", port: 443, },
  ]
  for name in ["bad name", snapshot.policies[0].name] {
    snapshot.policies[1] = { ..snapshot.policies[1], name, }
    let single = @test.expect_error(() => {
      @policy.evaluate(snapshot, "web", "api", 443)
    })
    let batch = @test.expect_error(() => {
      @policy.evaluate_many(snapshot, queries)
    })
    assert_true(single is Invalid("doc[6].metadata.name", _))
    assert_true(batch is Invalid("doc[6].metadata.name", _))
  }
}

///|
test "actual seven-document YAML, not a second copy of the model" {
  let snapshot = @manifest.parse(fixture(), complete=true)
  assert_eq(snapshot.namespace_name, "demo")
  assert_eq(snapshot.pods.length(), 3)
  assert_eq(snapshot.policies.length(), 3)
  let web = @policy.evaluate(snapshot, "web", "api", 443)
  assert_true(web.allowed())
  assert_false(web.egress.isolated())
  assert_eq(web.ingress.selected[0].location, "doc[5].spec")
  assert_eq(web.ingress.selected[0].matched_rules, [0])
  assert_eq(web.ingress.selected[1].matched_rules, [])
  let http = @policy.evaluate(snapshot, "web", "api", 80)
  assert_false(http.allowed())
  assert_false(http.ingress.allowed())
  assert_true(http.egress.allowed())
  let batch = @policy.evaluate(snapshot, "batch", "api", 443)
  assert_false(batch.allowed())
  assert_false(batch.egress.allowed())
  assert_eq(batch.egress.selected[0].location, "doc[7].spec")
  assert_eq(batch.ingress.selected[0].matched_rules, [])
  assert_eq(batch.ingress.selected[1].matched_rules, [0])
  assert_true(batch.ingress.allowed())
}

///|
test "remove the egress isolation or reorder the two grants in the file" {
  let docs = fixture().split("---\n").map(v => v.to_owned()).to_array()
  let last = docs.pop().unwrap()
  let less = @manifest.parse(docs.join("---\n"), complete=true)
  assert_true(@policy.evaluate(less, "batch", "api", 443).allowed())
  docs.swap(4, 5)
  docs.push(last)
  let swapped = @manifest.parse(docs.join("---\n"), complete=true)
  let web = @policy.evaluate(swapped, "web", "api", 443)
  assert_true(web.allowed())
  assert_eq(web.ingress.selected[1].policy, "allow-web-to-api")
  assert_eq(web.ingress.selected[1].location, "doc[6].spec")
  assert_eq(web.ingress.selected[1].matched_rules, [0])
  assert_false(@policy.evaluate(swapped, "web", "api", 80).allowed())
  let batch = @policy.evaluate(swapped, "batch", "api", 443)
  assert_false(batch.allowed())
  assert_eq(batch.ingress.selected[0].matched_rules, [0])
}

///|
test "explicit directions, wildcard rule, missing restrictions and TCP default" {
  let text = fixture()
  for
    grant in [
      "[{}]", "[{to: [], ports: []}]", "[{to: [{podSelector: {}}], ports: [{port: 443}]}]",
      "[{ports: [{protocol: TCP}]}]",
    ] {
    let changed = text.replace(old="egress: []", new="egress: " + grant)
    let snapshot = @manifest.parse(changed, complete=true)
    let batch = @policy.evaluate(snapshot, "batch", "api", 443)
    assert_true(batch.allowed())
    assert_eq(batch.egress.selected[0].matched_rules, [0])
  }
  let both = text.replace(old="[Egress]", new="[Ingress, Egress]")
  let snapshot = @manifest.parse(both, complete=true)
  assert_false(@policy.evaluate(snapshot, "web", "batch", 443).allowed())
}

///|
test "outbound grants select the destination and the TCP destination port" {
  let text = fixture()
    .replace(old="[Egress]", new="[Egress, Egress]")
    .replace(
      old="egress: []",
      new="egress: [{to: [{podSelector: {matchLabels: {role: api}}}], ports: [{port: 443}]}]",
    )
  let snapshot = @manifest.parse(text, complete=true)
  let ok = @policy.evaluate(snapshot, "batch", "api", 443)
  assert_true(ok.allowed())
  assert_eq(ok.egress.selected.length(), 1)
  assert_false(@policy.evaluate(snapshot, "batch", "web", 443).egress.allowed())
  assert_false(@policy.evaluate(snapshot, "batch", "api", 80).egress.allowed())
  assert_true(
    parse_error(
      text.replace(old="[Egress, Egress]", new="[Ingress, Egress, Egress]"),
    )
    is Invalid(_, _),
  )
}

///|
test "opposite directions can deny different ports on the same pair" {
  let text = fixture().replace(
    old="egress: []",
    new="egress: [{to: [{podSelector: {matchLabels: {role: api}}}], ports: [{protocol: TCP, port: 80}]}]",
  )
  let snapshot = @manifest.parse(text, complete=true)
  let results = @policy.evaluate_many(snapshot, [
    { source: "batch", destination: "api", port: 443, },
    { source: "batch", destination: "api", port: 80, },
    { source: "batch", destination: "web", port: 80, },
  ])
  assert_eq(results.map(d => d.allowed()), [false, false, false])
  assert_eq(results.map(d => d.egress.allowed()), [false, true, false])
  assert_eq(results.map(d => d.ingress.allowed()), [true, false, true])
  assert_eq(results[0].egress.selected[0].missed_rules, [PortMismatch(0)])
  assert_eq(results[0].ingress.selected[1].matched_rules, [0])
  assert_eq(results[1].egress.selected[0].matched_rules, [0])
  assert_eq(results[1].ingress.selected[1].missed_rules, [PortMismatch(0)])
  assert_eq(results[2].egress.selected[0].missed_rules, [PeerMismatch(0)])
}

///|
test "unsupported policy conditions are never silently dropped" {
  let text = fixture()
  for
    (old, new) in [
      ("port: 443", "port: https"),
      ("protocol: TCP", "protocol: UDP"),
      ("port: 443", "port: 443\n      endPort: 444"),
      ("- podSelector:", "- namespaceSelector:"),
      ("- podSelector:", "- ipBlock:"),
      ("matchLabels:", "matchExpressions:"),
      ("policyTypes: [Ingress]", ""),
      ("policyTypes: [Ingress]", "policyTypes: []"),
      ("namespace: demo", "namespace: other"),
      ("containers:", "hostNetwork: true\n  containers:"),
    ] {
    assert_true(
      parse_error(text.replace(old~, new~)) is Unsupported(_, _),
      msg=new,
    )
  }
  let named = parse_error(text.replace(old="port: 443", new="port: https"))
  assert_true(named is Unsupported("doc[5].spec.ingress[0].ports[0].port", _))
}

///|
test "bad input is distinct from unsupported conditions" {
  let text = fixture()
  for n in ["0", "-1", "65536", "4294967739", "\"443\"", "true", "[]"] {
    let input = text.replace(old="port: 443", new="port: " + n)
    assert_true(parse_error(input) is Invalid(_, _), msg=n)
  }
  for
    (old, new) in [
      ("role: web", "role: true"),
      ("kind: Pod", "kind: Pod\nkind: Pod"),
      ("egress: []", "egress: [{to: [{}]}]"),
      ("egress: []", "egress: [{from: []}]"),
      ("[Egress]", "[Bogus]"),
      ("protocol: TCP", "protocol: TYPO"),
    ] {
    assert_true(parse_error(text.replace(old~, new~)) is Invalid(_, _), msg=new)
  }
  assert_true(parse_error("broken: [") is Invalid(_, _))
}

///|
test "ambiguous YAML is stopped before scalar conversion" {
  let text = fixture()
  for
    (old, new) in [
      ("port: 443", "port: 0443"),
      ("port: 443", "port: !!int 443"),
      ("role: web", "role: NULL"),
      ("role: web", "role: Null"),
      ("role: web", "role: yes"),
      ("role: web", "role: &label web"),
    ] {
    assert_true(
      parse_error(text.replace(old~, new~)) is Unsupported(_, _),
      msg=new,
    )
  }
}

///|
test "completeness attestation and Pod label knowledge are independent" {
  let text = fixture()
  let partial = @manifest.parse(text, complete=false)
  let err = @test.expect_error(() => {
    @policy.evaluate(partial, "web", "api", 443)
  })
  assert_true(err is Incomplete(_, _))
  let key = "labels:\n    role: web"
  let unknown = @manifest.parse(text.replace(old=key, new=""), complete=true)
  let missing = @test.expect_error(() => {
    @policy.evaluate(unknown, "web", "api", 443)
  })
  assert_true(missing is Incomplete("doc[2].metadata.labels", _))
  let empty = @manifest.parse(
    text.replace(old=key, new="labels: {}"),
    complete=true,
  )
  assert_false(@policy.evaluate(empty, "web", "api", 443).allowed())
}

///|
test "a control character must not hide the final egress isolation policy" {
  let text = fixture()
  let start = "---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  namespace: demo\n  name: deny-batch-egress"
  let truncated = text.replace(old=start, new="\u0000" + start)
  assert_true(parse_error(truncated) is Invalid(_, _))
}

///|
test "empty mapping keys are invalid, empty string label values are legal" {
  let text = fixture()
  for
    entry in [
      "\"\": different", "role: \"web 2\"", "bad/key/name: web", "bad..org/role: web",
    ] {
    let bad = text.replace(old="          role: web", new="          " + entry)
    assert_true(parse_error(bad) is Invalid(_, _), msg=entry)
  }
  let ok = text.replace_all(old="role: web", new="example.org/Role_1: \"\"")
  let snapshot = @manifest.parse(ok, complete=true)
  assert_true(@policy.evaluate(snapshot, "web", "api", 443).allowed())
}

///|
test "evidence includes both matching grants" {
  let text = fixture().replace(
    old="          role: batch",
    new="          role: web",
  )
  let snapshot = @manifest.parse(text, complete=true)
  let result = @policy.evaluate(snapshot, "web", "api", 443)
  assert_eq(result.ingress.selected.length(), 2)
  for hit in result.ingress.selected {
    assert_eq(hit.matched_rules, [0])
  }
}

///|
test "duplicate object names are located in metadata and scoped by kind" {
  let text = fixture()
  let policy = text.replace(
    old="name: allow-batch-to-api",
    new="name: allow-web-to-api",
  )
  assert_true(parse_error(policy) is Invalid("doc[6].metadata.name", _))
  let pod = text.replace(old="name: batch", new="name: web")
  assert_true(parse_error(pod) is Invalid("doc[3].metadata.name", _))
  let same_name = text.replace(old="name: allow-web-to-api", new="name: web")
  let snapshot = @manifest.parse(same_name, complete=true)
  assert_true(@policy.evaluate(snapshot, "web", "api", 443).allowed())
}

///|
test "a structured selector edited after parsing gets the same error path as YAML" {
  let text = fixture()
  let invalid = text.replace(
    old="      role: batch\n  policyTypes: [Egress]",
    new="      role: \"batch \"\n  policyTypes: [Egress]",
  )
  let location = "doc[7].spec.podSelector.matchLabels.role"
  guard parse_error(invalid) is Invalid(yaml_path, _) else {
    fail("expected an invalid YAML selector value")
  }
  assert_eq(yaml_path, location)
  let snapshot = @manifest.parse(text, complete=true)
  snapshot.policies[2].selector["role"] = "batch "
  let problem = @test.expect_error(() => {
    @policy.evaluate(snapshot, "batch", "api", 443)
  })
  guard problem is Invalid(edited_path, _) else {
    fail("expected an invalid structured selector value")
  }
  assert_eq(edited_path, location)
}
