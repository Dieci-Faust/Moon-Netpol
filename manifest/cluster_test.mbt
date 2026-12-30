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
fn blue_query() -> @policy.ScopedQuery {
  { ..cross_query(), source: { namespace_name: "blue", name: "p", }, }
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
      ("{key: zone, operator: In, values: [NULL]}", "values[0]"),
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
  // The namespace name label always exists, even when absent from the YAML.
  let numeric = text.replace(
    old~,
    new="namespaceSelector: {matchLabels: {12: east}}",
  )
  assert_true(cluster_error(numeric) is Invalid(_, _))
  for
    (input, red) in [
      (numeric.replace(old="12: east", new="\"12\": east"), false),
      (replace_expr("{key: zone, operator: In, values: [\"NULL\"]}"), false),
      (
        replace_expr(
          "{key: kubernetes.io/metadata.name, operator: DoesNotExist}",
        ),
        false,
      ),
      (
        replace_expr(
          "{key: kubernetes.io/metadata.name, operator: NotIn, values: [blue]}",
        ),
        true,
      ),
    ] {
    let s = @manifest.parse_cluster(input, complete=true)
    let rows = @policy.evaluate_scoped_many(s, [cross_query(), blue_query()])
    assert_eq(rows[0].allowed(), red)
    assert_false(rows[1].allowed())
    assert_eq(rows[1].ingress.selected[0].missed_rules, [PeerMismatch(0)])
    if red {
      assert_eq(rows[0].ingress.selected[0].matched_rules, [0])
    } else {
      assert_eq(rows[0].ingress.selected[0].missed_rules, [PeerMismatch(0)])
    }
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

///|
test "null peer scope keeps the local client and raw policy positions" {
  let input = cross_text().replace(
    old="---\napiVersion: networking",
    new="---\n---\napiVersion: networking",
  )
  let scoped = input.replace(
    old="namespaceSelector: {matchLabels: {zone: east}}",
    new="namespaceSelector: NULL",
  )
  let s = @manifest.parse_cluster(scoped, complete=true)
  let rows = @policy.evaluate_scoped_many(s, [cross_query(), blue_query()])
  assert_false(rows[0].allowed())
  assert_eq(rows[0].egress.selected[0].location, "doc[8].spec")
  assert_eq(rows[0].egress.selected[0].matched_rules, [0])
  assert_eq(rows[0].ingress.selected[0].location, "doc[9].spec")
  assert_eq(rows[0].ingress.selected[0].missed_rules, [PeerMismatch(0)])
  assert_true(rows[1].allowed())

  // Replacing the whole list with null removes the peer restriction.
  let old = "from:\n    - namespaceSelector: NULL\n      podSelector: {matchLabels: {role: client}}"
  fn from(value : String) -> String {
    scoped.replace(old~, new="from: " + value)
  }
  let all = @manifest.parse_cluster(from("null"), complete=true)
  assert_true(@policy.evaluate_scoped(all, cross_query()).allowed())
  for value in ["[null]", "[{ipBlock: null}]"] {
    assert_true(
      cluster_error(from(value)) is Invalid("doc[9].spec.ingress[0].from[0]", _),
    )
  }
  assert_true(
    cluster_error(from("[{ipBlock: {}}]"))
    is Unsupported("doc[9].spec.ingress[0].from[0].ipBlock", _),
  )
}

///|
test "null direction elements, omitted port constraints and target labels" {
  let text = cross_text()
  fn types(value : String) -> String {
    text.replace(old="policyTypes: [Ingress]", new="policyTypes:" + value)
  }
  assert_true(
    cluster_error(types(" [Ingress, null]"))
    is Invalid("doc[8].spec.policyTypes[1]", _),
  )
  assert_true(cluster_error(types("")) is Invalid("doc[8].spec.policyTypes", _))
  assert_true(
    cluster_error(types(" []")) is Unsupported("doc[8].spec.policyTypes", _),
  )
  let q = cross_query()
  let repeated = @manifest.parse_cluster(
    types(" [Ingress, Ingress]"),
    complete=true,
  )
  assert_true(@policy.evaluate_scoped(repeated, q).allowed())
  fn ports(value : String) -> String {
    text.replace_all(old="protocol: TCP\n      port: 443", new=value)
  }
  for
    (fields, allow_http) in [
      ("protocol: null\n      port: 443\n      endPort: null", false),
      ("protocol: TCP\n      port: null", true),
    ] {
    let s = @manifest.parse_cluster(ports(fields), complete=true)
    assert_true(@policy.evaluate_scoped(s, q).allowed())
    assert_eq(
      @policy.evaluate_scoped(s, { ..q, port: 80, }).allowed(),
      allow_http,
    )
  }
  assert_true(
    cluster_error(ports("port: 443\n      endPort: 444"))
    is Unsupported("doc[7].spec.egress[0].ports[0].endPort", _),
  )

  let bare = text.replace(
    old="podSelector: {matchLabels: {role: client}}",
    new="podSelector:\n    matchLabels:",
  )
  assert_true(
    cluster_error(bare) is Invalid("doc[7].spec.podSelector.matchLabels", _),
  )
  let all = @manifest.parse_cluster(
    bare.replace(old="matchLabels:\n", new="matchLabels: null\n"),
    complete=true,
  )
  let other = {
    ..q,
    source: { namespace_name: "red", name: "q", },
    destination: q.source,
  }
  let d = @policy.evaluate_scoped(all, other)
  assert_false(d.allowed())
  assert_eq(d.egress.selected[0].missed_rules, [PeerMismatch(0)])
}

///|
test "Pod namespace and labels distinguish missing, invalid and valid nonmatches" {
  let text = cross_text()
  let old = "  namespace: red\n"
  for value in ["null", "\"\""] {
    assert_true(
      cluster_error(text.replace(old~, new="  namespace: \{value}\n"))
      is Invalid("doc[3].metadata.namespace", _),
    )
  }
  assert_true(
    cluster_error(text.replace(old~, new=""))
    is Incomplete("doc[3].metadata.namespace", _),
  )
  fn labels(value : String) -> String {
    text.replace(
      old="labels: {role: client, mark: \"\"}",
      new="labels:" + value,
    )
  }
  for value in ["", " []"] {
    assert_true(
      cluster_error(labels(value)) is Invalid("doc[3].metadata.labels", _),
    )
  }
  assert_true(
    cluster_error(labels(" null")) is Incomplete("doc[3].metadata.labels", _),
  )
  assert_true(
    cluster_error(labels(" {role: null}"))
    is Unsupported("doc[3].metadata.labels.role", _),
  )
  for value in [" {}", " {role: \"null\"}", " {role: \"\"}"] {
    let s = @manifest.parse_cluster(labels(value), complete=true)
    let d = @policy.evaluate_scoped(s, cross_query())
    assert_false(d.egress.isolated())
    assert_false(d.allowed())
    assert_eq(d.ingress.selected[0].missed_rules, [PeerMismatch(0)])
  }
}

///|
test "hostNetwork field collisions and anchors in ignored Pod annotations" {
  let text = cross_text()
  fn with_field(field : String) -> String {
    text.replace(old="  containers:", new="  \{field}\n  containers:")
  }
  // In source-major order, only red/p may send to blue/q. It cannot send elsewhere.
  let expected : ReadOnlyArray[Bool] = [
    false, false, true, true, true, false, true, true, false, true, true, true,
  ]
  for field in ["hostNetwork: false", "hostNetwork: null"] {
    let s = @manifest.parse_cluster(with_field(field), complete=true)
    assert_eq(
      @policy.evaluate_matrix(s, 443).map(c => c.decision.allowed()),
      expected,
    )
  }
  for
    field in ["HostNetwork: false", "hostNetwork: false\n  HostNetwork: false"] {
    assert_true(
      cluster_error(with_field(field)) is Invalid("doc[3].spec.HostNetwork", _),
    )
  }
  assert_true(
    cluster_error(with_field("hostNetwork: true"))
    is Unsupported("doc[3].spec.hostNetwork", _),
  )
  let anchor = text.replace(
    old="  name: p",
    new="  name: p\n  annotations: {note: &a value}",
  )
  assert_true(cluster_error(anchor) is Unsupported(_, _))
}

///|
test "later edits cannot change earlier evidence or bypass batch and matrix checks" {
  let s = @manifest.parse_cluster(cross_text(), complete=true)
  let q = cross_query()
  let queries = [q, blue_query(), { ..q, destination: q.source, }]
  assert_true(
    @test.expect_error(() => @policy.evaluate_scoped_many(s, queries))
    is Unsupported("queries[2]", _),
  )
  let before = @policy.evaluate_scoped(s, q)
  assert_true(before.allowed())
  s.policies[1].ingress.unwrap().clear()
  let after = @policy.evaluate_scoped(s, q)
  assert_false(after.allowed())
  assert_true(after.ingress.isolated())
  assert_false(after.ingress.selected[0].has_rules())
  assert_eq(before.ingress.selected[0].matched_rules, [0])
  assert_true(before.allowed())

  let empty : @policy.ClusterSnapshot = {
    complete: true,
    pods: [],
    policies: [],
    namespaces: [{ name: "demo", location: "demo", labels: None, }],
  }
  assert_true(
    @test.expect_error(() => @policy.evaluate_matrix(empty, 443))
    is Incomplete("demo.labels", _),
  )
  empty.namespaces[0] = { ..empty.namespaces[0], labels: Some({}), }
  assert_true(@policy.evaluate_matrix(empty, 443).is_empty())
  assert_true(
    @test.expect_error(() => @policy.evaluate_matrix(empty, 0))
    is Invalid("matrix.port", _),
  )
}
