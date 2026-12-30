///|
fn cross_text() -> String raise {
  @fs.read_file_to_string("fixtures/cross.yaml").replace_all(
    old="\r\n",
    new="\n",
  )
}

///|
fn cross_query() -> @policy.ScopedQuery {
  {
    source: { namespace_name: "red", name: "p", },
    destination: { namespace_name: "blue", name: "q", },
    port: 443,
  }
}

///|
fn cluster_error(text : String) -> @policy.Problem raise {
  @test.expect_error(() => {
    @manifest.parse_cluster(text, complete=true).validate()
  })
}

///|
test "source-major directed matrices bind each ordered pair to its own rule evidence" {
  let input = cross_text()
  let s = @manifest.parse_cluster(input, complete=true)
  let names = ["red/p", "red/q", "blue/p", "blue/q"]
  let pairs = [
    (0, 1),
    (0, 2),
    (0, 3),
    (1, 0),
    (1, 2),
    (1, 3),
    (2, 0),
    (2, 1),
    (2, 3),
    (3, 0),
    (3, 1),
    (3, 2),
  ]
  for port in [443, 80] {
    let cells = @policy.evaluate_matrix(s, port)
    assert_eq(cells.length(), 12)
    for k, pair in pairs {
      let (i, j) = pair
      let { query, decision, } = cells[k]
      assert_eq(query.source.qualified(), names[i])
      assert_eq(query.destination.qualified(), names[j])
      assert_eq(query.port, port)
      let grant = i == 0 && j == 3 && port == 443
      assert_eq(decision.egress.isolated(), i == 0)
      assert_eq(decision.ingress.isolated(), j == 3)
      assert_eq(decision.egress.allowed(), i != 0 || grant)
      assert_eq(decision.ingress.allowed(), j != 3 || grant)
      assert_eq(decision.allowed(), (i != 0 && j != 3) || grant)
      assert_eq(decision, @policy.evaluate_scoped(s, query))
    }
  }
  let docs = input.split("---\n").map(s => s.to_owned()).to_array()
  docs.swap(6, 7)
  let changed = @manifest.parse_cluster(docs.join("---\n"), complete=true)
  let d = @policy.evaluate_scoped(changed, cross_query())
  assert_eq(d.egress.selected[0].policy, "red/gate")
  assert_eq(d.egress.selected[0].location, "doc[8].spec")
  assert_eq(d.ingress.selected[0].policy, "blue/gate")
  assert_eq(d.ingress.selected[0].location, "doc[7].spec")
  assert_true(d.allowed())
  for pods in [[], [s.pods[0]]] {
    let small = { ..s, pods, }
    assert_true(@policy.evaluate_matrix(small, 443).is_empty())
    assert_true(
      @test.expect_error(() => @policy.evaluate_matrix(small, 65536))
      is Invalid("matrix.port", _),
    )
  }
}

///|
test "unknown namespaces, invalid duplicates, malformed peers and legacy bounds" {
  let input = cross_text()
  assert_true(parse_error(input) is Unsupported("doc[2].metadata.name", _))
  let key = "  labels: {zone: east}"
  let unknown = input.replace(old=key, new="")
  assert_true(cluster_error(unknown) is Incomplete("doc[1].metadata.labels", _))
  let empty = @manifest.parse_cluster(
    input.replace(old=key, new="  labels: {}"),
    complete=true,
  )
  assert_false(@policy.evaluate_scoped(empty, cross_query()).allowed())
  let partial = @manifest.parse_cluster(input, complete=false)
  assert_true(
    @test.expect_error(() => @policy.evaluate_matrix(partial, 443))
    is Incomplete("snapshot", _),
  )
  let docs = input.split("---\n").map(s => s.to_owned()).to_array()
  for i in [0, 2, 7] {
    assert_true(
      cluster_error(input + "---\n" + docs[i])
      is Invalid("doc[9].metadata.name", _),
    )
  }
  ignore(docs.remove(0))
  assert_true(
    cluster_error(docs.join("---\n"))
    is Incomplete("doc[2].metadata.namespace", _),
  )
  let pair = "namespaceSelector: {matchLabels: {zone: west}}\n      podSelector: {matchLabels: {role: api}}"
  assert_true(
    cluster_error(input.replace(old=pair, new="{}"))
    is Invalid("doc[7].spec.egress[0].to[0]", _),
  )
  assert_true(
    cluster_error(input.replace(old=pair, new="ipBlock: {}"))
    is Unsupported("doc[7].spec.egress[0].to[0].ipBlock", _),
  )
  assert_true(
    cluster_error(
      input.replace(old=pair, new="ipBlock: {}\n      podSelector: {}"),
    )
    is Invalid("doc[7].spec.egress[0].to[0].ipBlock", _),
  )
  assert_true(
    cluster_error(
      input.replace(old="  name: red", new="  name: red\n  namespace: red"),
    )
    is Invalid("doc[1].metadata.namespace", _),
  )
}

///|
test "expression decoding rejects malformed values with the original requirement path" {
  let text = cross_text()
  let old = "namespaceSelector: {matchLabels: {zone: east}}"
  fn replace_expr(expr : String) -> String {
    text.replace(old~, new="namespaceSelector: {matchExpressions: [\{expr}]}")
  }
  for
    (expr, field) in [
      ("{key: zone, operator: In}", "values"),
      ("{key: zone, operator: NotIn, values: []}", "values"),
      ("{key: zone, operator: Exists, values: [east]}", "values"),
      ("{key: zone, operator: DoesNotExist, values: [\"\"]}", "values"),
      ("{key: zone, operator: In, values: east}", "values"),
      ("{key: zone, operator: In, values: [east, 1]}", "values[1]"),
      ("{key: zone, operator: In, values: [false]}", "values[0]"),
      ("{key: zone, operator: In, values: [\"bad!\"]}", "values[0]"),
      ("{key: zone, operator: Bad}", "operator"),
      ("{key: zone}", "operator"),
      ("{operator: Exists}", "key"),
      ("{key: bad/key/key, operator: Exists}", "key"),
      ("{key: zone, operator: Exists, value: east}", "value"),
    ] {
    guard cluster_error(replace_expr(expr)) is Invalid(path, _) else {
      fail(expr)
    }
    assert_eq(
      path,
      "doc[8].spec.ingress[0].from[0].namespaceSelector.matchExpressions[0].\{field}",
    )
  }
  for
    expr in [
      "{key: zone, operator: In, values: [west, east]}", "{key: zone, operator: Exists, values: []}",
      "{key: zone, operator: Exists}, {key: zone, operator: Exists}", "{key: missing, operator: DoesNotExist}",
      "{key: missing, operator: NotIn, values: [\"\"]}", "{key: kubernetes.io/metadata.name, operator: In, values: [red]}",
    ] {
    let s = @manifest.parse_cluster(replace_expr(expr), complete=true)
    assert_true(@policy.evaluate_scoped(s, cross_query()).allowed())
  }
}

///|
test "unquoted YAML number coercion cannot hide an isolating selector" {
  let input = cross_text()
    .replace(old="mark: \"\"", new="1__2: block")
    .replace(
      old="podSelector: {matchLabels: {role: client}}",
      new="podSelector: {matchLabels: {\"12\": block}}",
    )
    .replace(old="port: 443", new="port: 80")
  assert_true(cluster_error(input) is Invalid(_, _))
  let numeric = @manifest.parse_cluster(
    input.replace(old="1__2", new="\"12\""),
    complete=true,
  )
  assert_false(@policy.evaluate_scoped(numeric, cross_query()).allowed())
  for value in ["1__2", "1e_2", "1_.0", "1_foo"] {
    let quoted = @manifest.parse_cluster(
      input.replace(old="1__2", new="\"\{value}\""),
      complete=true,
    )
    assert_true(@policy.evaluate_scoped(quoted, cross_query()).allowed())
  }
  let text = cross_text()
  for value in ["1__2", "1e_2", "1_.0"] {
    let expr = "matchExpressions: [{key: role, operator: In, values: [\{value}]}]"
    assert_true(
      cluster_error(text.replace(old="matchLabels: {role: api}", new=expr))
      is Invalid(_, _),
    )
  }
  let old = @manifest.parse(
    fixture().replace(old="port: 443", new="port: 4_43"),
    complete=true,
  )
  assert_true(@policy.evaluate(old, "web", "api", 443).allowed())
  assert_true(
    parse_error(fixture().replace(old="port: 443", new="port: 1__0"))
    is Invalid(_, _),
  )
  assert_true(
    parse_error(fixture().replace(old="role: web", new="role: 1.2_3"))
    is Invalid(_, _),
  )
  let plain = @manifest.parse_cluster(
    input.replace(old="1__2", new="1_foo"),
    complete=true,
  )
  assert_true(@policy.evaluate_scoped(plain, cross_query()).allowed())
}

///|
test "cluster envelope, omitted selectors, shape and direction failures" {
  let input = cross_text()
  let missing = input.replace(
    old="  podSelector: {matchLabels: {role: client}}\n",
    new="",
  )
  let all = @manifest.parse_cluster(missing, complete=true)
  let q = { ..cross_query(), source: { namespace_name: "red", name: "q", }, }
  assert_true(@policy.evaluate_scoped(all, q).egress.isolated())
  assert_true(cluster_error("") is Incomplete("snapshot", _))
  assert_true(
    cluster_error(input.replace(old="kind: Pod", new="kind: Service"))
    is Unsupported("doc[3].kind", _),
  )
  assert_true(
    cluster_error(input.replace(old="apiVersion: v1", new="apiVersion: v2"))
    is Unsupported("doc[1].apiVersion", _),
  )
  assert_true(
    cluster_error(input.replace(old="name: red", new="name: Bad"))
    is Invalid("doc[1].metadata.name", _),
  )
  assert_true(
    cluster_error(input.replace(old="name: p", new="name: \"\""))
    is Invalid("doc[3].metadata.name", _),
  )
  assert_true(
    cluster_error(
      input.replace(
        old="  containers:",
        new="  hostNetwork: \"false\"\n  containers:",
      ),
    )
    is Invalid("doc[3].spec.hostNetwork", _),
  )
  assert_true(
    cluster_error(input.replace(old="[Egress]", new="[Ingress]"))
    is Unsupported("doc[7].spec.egress", _),
  )
  assert_true(
    cluster_error(
      input.replace(
        old="matchLabels: {zone: west}",
        new="matchExpressions: [bad]",
      ),
    )
    is Invalid(
      "doc[7].spec.egress[0].to[0].namespaceSelector.matchExpressions[0]",
      _,
    ),
  )
  for alt in ["+443", "&num [443]", "[".repeat(65) + "443" + "]".repeat(65)] {
    assert_true(
      cluster_error(input.replace(old="port: 443", new="port: " + alt))
      is Unsupported(_, _),
    )
  }
}
