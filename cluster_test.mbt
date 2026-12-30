///|
fn scoped_id(ns : String, name : String) -> @moon_netpol.NamespacedName {
  { namespace_name: ns, name, }
}

///|
fn two_spaces() -> @moon_netpol.ClusterSnapshot {
  let shared : Map[String, String] = Map([])
  let data : @moon_netpol.ClusterSnapshot = {
    complete: true,
    namespaces: [],
    pods: [],
    policies: [],
  }
  for i, name in ["red", "blue"] {
    data.namespaces.push({ name, labels: Some(shared), location: name, })
    data.pods.push({
      id: scoped_id(name, "p"),
      labels: Some({}),
      location: "\{name}/p",
    })
    data.policies.push({
      id: scoped_id(name, "p"),
      location: "doc[\{i+5}].spec",
      selector: @moon_netpol.LabelSelector::new(),
      ingress: Some([]),
      egress: None,
    })
  }
  data
}

///|
test "same name across kinds and namespaces, same-kind duplicates fail first" {
  let s = two_spaces()
  s.validate()
  assert_true(s.namespaces[0].labels.unwrap().is_empty())
  let second = s.policies[1]
  s.policies[1] = {
    ..second,
    id: s.policies[0].id,
    selector: @moon_netpol.LabelSelector::new(match_labels={ "bad ": "" }),
  }
  assert_true(
    @test.expect_error(() => s.validate()) is Invalid("doc[6].metadata.name", _),
  )
  s.policies[1] = second
  s.pods.push({ ..s.pods[0], labels: None, location: "copy", })
  assert_true(@test.expect_error(() => s.validate()) is Invalid("copy.name", _))
  ignore(s.pods.pop())
  s.namespaces.push(s.namespaces[1])
  assert_true(@test.expect_error(() => s.validate()) is Invalid("blue.name", _))
}

///|
test "unknown, absent, contradictory and malformed are distinct" {
  let s = two_spaces()
  let partial = { ..s, complete: false, }
  assert_true(
    @test.expect_error(() => partial.validate()) is Incomplete("snapshot", _),
  )
  let red = s.namespaces[0]
  s.namespaces[0] = {
    ..red,
    labels: Some({ "kubernetes.io/metadata.name": "blue" }),
  }
  assert_true(
    @test.expect_error(() => s.validate())
    is Invalid("red.labels.kubernetes.io/metadata.name", _),
  )
  s.namespaces[0] = { ..red, labels: None, }
  assert_true(
    @test.expect_error(() => s.validate()) is Incomplete("red.labels", _),
  )
  s.namespaces[0] = {
    ..red,
    labels: Some({ "kubernetes.io/metadata.name": "red" }),
  }
  s.validate()
  s.pods[1] = { ..s.pods[1], labels: None, }
  assert_true(
    @test.expect_error(() => s.validate()) is Incomplete("blue/p.labels", _),
  )
  ignore(s.namespaces.pop())
  assert_true(
    @test.expect_error(() => s.validate()) is Incomplete("blue/p.namespace", _),
  )
  ignore(s.pods.pop())
  assert_true(
    @test.expect_error(() => s.validate())
    is Incomplete("doc[6].metadata.namespace", _),
  )
  s.policies[1] = { ..s.policies[1], id: scoped_id("Bad", "p"), }
  assert_true(
    @test.expect_error(() => s.validate())
    is Invalid("doc[6].metadata.namespace", _),
  )
}

///|
fn red_to_blue() -> @moon_netpol.ScopedQuery {
  {
    source: scoped_id("red", "p"),
    destination: scoped_id("blue", "p"),
    port: 443,
  }
}

///|
test "peer intersection, list union, implicit namespace and both isolated sides" {
  let s = two_spaces()
  let q = red_to_blue()
  let red = @moon_netpol.LabelSelector::new(match_labels={
    "kubernetes.io/metadata.name": "red",
  })
  let any = @moon_netpol.LabelSelector::new()
  let absent = @moon_netpol.LabelSelector::new(match_labels={ "role": "api" })
  let scoped : @moon_netpol.Peer = {
    namespace_selector: Some(red),
    pod_selector: Some(any),
  }
  let same_ns = { ..scoped, namespace_selector: None, }
  let ns_only = { ..scoped, pod_selector: None, }
  let both = { ..scoped, pod_selector: Some(absent), }
  let p80 = @moon_netpol.Port::new(Tcp, Some(80))
  s.policies[1] = {
    ..s.policies[1],
    ingress: Some([
      { peers: [same_ns], ports: [], },
      { peers: [both], ports: [p80], },
      { peers: [ns_only, same_ns], ports: [p80], },
      { peers: [scoped], ports: [], },
      {
        peers: [{ namespace_selector: Some(any), pod_selector: None, }],
        ports: [],
      },
    ]),
  }
  s.policies[0] = { ..s.policies[0], egress: Some([]), }
  let result = @moon_netpol.evaluate_scoped(s, q)
  assert_false(result.allowed())
  assert_false(result.egress.allowed())
  assert_true(result.ingress.allowed())
  assert_eq(result.egress.selected.length(), 1)
  assert_eq(result.egress.selected[0].policy, "red/p")
  assert_false(result.egress.selected[0].has_rules())
  assert_eq(result.ingress.selected.length(), 1)
  let hit = result.ingress.selected[0]
  assert_eq(hit.policy, "blue/p")
  assert_eq(hit.location, "doc[6].spec")
  assert_eq(hit.matched_rules, [3, 4], msg="namespace identity label")
  assert_eq(hit.missed_rules, [
    PeerMismatch(0),
    PeerAndPortMismatch(1),
    PortMismatch(2),
  ])
  s.policies[0] = {
    ..s.policies[0],
    egress: Some([{ peers: [], ports: [], }]),
  }
  let reverse = { ..q, source: q.destination, destination: q.source, }
  let rows = @moon_netpol.evaluate_scoped_many(s, [
    q,
    reverse,
    { ..q, port: 80, },
    q,
  ])
  assert_eq(rows.map(d => d.allowed()), [true, false, true, true])
  assert_false(rows[1].egress.isolated())
  assert_eq(rows[1].ingress.selected[0].policy, "red/p")
  assert_eq(rows[2].ingress.selected[0].matched_rules, [2, 3, 4])
  assert_eq(rows[3], rows[0])
  assert_false(result.allowed())
}

///|
test "query syntax precedes lookup of either endpoint" {
  let s = two_spaces()
  let q = red_to_blue()
  let missing = scoped_id("red", "missing")
  let bad = scoped_id("Bad", "Bad")
  for
    (src, dst, port, field) in [
      (bad, bad, 0, "port"),
      (bad, bad, 443, "source.namespace"),
      (scoped_id("red", "Bad"), bad, 443, "source.name"),
      (missing, bad, 443, "destination.namespace"),
      (
        scoped_id("absent", "p"),
        scoped_id("red", "Bad"),
        443,
        "destination.name",
      ),
    ] {
    let invalid : @moon_netpol.ScopedQuery = {
      source: src,
      destination: dst,
      port,
    }
    guard @test.expect_error(() => @moon_netpol.evaluate_scoped(s, invalid))
      is Invalid(path, _) else {
      fail("query syntax: \{field}")
    }
    assert_eq(path, "query.\{field}")
    guard @test.expect_error(() => {
        @moon_netpol.evaluate_scoped_many(s, [q, invalid])
      })
      is Invalid(at, _) else {
      fail("batch syntax: \{field}")
    }
    assert_eq(at, "queries[1].\{field}")
  }
}

///|
test "scope errors, unselected invalid peers and last query failure" {
  let s = two_spaces()
  let q = red_to_blue()
  for
    (bad, field) in [
      (scoped_id("red", "other"), "queries[1].destination"),
      (scoped_id("other", "p"), "queries[1].destination.namespace"),
    ] {
    guard @test.expect_error(() => {
        @moon_netpol.evaluate_scoped_many(s, [q, { ..q, destination: bad, }])
      })
      is Incomplete(path, _) else {
      fail("expected missing endpoint")
    }
    assert_eq(path, field)
  }
  assert_true(
    @test.expect_error(() => @moon_netpol.evaluate_scoped(s, { ..q, port: 0, }))
    is Invalid("query.port", _),
  )
  assert_true(
    @test.expect_error(() => {
      @moon_netpol.evaluate_scoped(s, { ..q, destination: q.source, })
    })
    is Unsupported("query", _),
  )
  s.policies[0] = {
    ..s.policies[0],
    ingress: Some([
      { peers: [{ namespace_selector: None, pod_selector: None, }], ports: [], },
    ]),
  }
  assert_true(
    @test.expect_error(() => @moon_netpol.evaluate_scoped_many(s, []))
    is Invalid("doc[5].spec.ingress[0].from[0]", _),
  )
}

///|
test "known missing, empty and nonempty label truth table, all selector positions" {
  let s = two_spaces()
  let q = red_to_blue()
  let key = "k"
  let in_empty : @moon_netpol.Requirement = { key, op: In, values: ["", ""], }
  let expressions : Array[(@moon_netpol.LabelSelector, Array[Bool])] = [
    (
      @moon_netpol.LabelSelector::new(match_expressions=[
        { key, op: In, values: ["z", "x"], },
      ]),
      [false, false, true],
    ),
    (
      @moon_netpol.LabelSelector::new(match_expressions=[
        { key, op: NotIn, values: ["z", "x"], },
      ]),
      [true, true, false],
    ),
    (
      @moon_netpol.LabelSelector::new(match_expressions=[
        { key, op: Exists, values: [], },
        { key, op: DoesNotExist, values: [], },
      ]),
      [false, false, false],
    ),
    (
      @moon_netpol.LabelSelector::new(match_expressions=[in_empty, in_empty]),
      [false, true, false],
    ),
    (
      @moon_netpol.LabelSelector::new(match_expressions=[
        { ..in_empty, op: NotIn, },
      ]),
      [true, false, true],
    ),
    (
      @moon_netpol.LabelSelector::new(match_expressions=[
        { key, op: Exists, values: [], },
      ]),
      [false, true, true],
    ),
    (
      @moon_netpol.LabelSelector::new(match_expressions=[
        { key, op: DoesNotExist, values: [], },
      ]),
      [true, false, false],
    ),
    (
      @moon_netpol.LabelSelector::new(match_labels={ "k": "" }),
      [false, true, false],
    ),
    (
      @moon_netpol.LabelSelector::new(match_labels={ "k": "" }, match_expressions=[
        { ..in_empty, op: NotIn, },
      ]),
      [false, false, false],
    ),
    (
      @moon_netpol.LabelSelector::new(match_labels={ "k": "x" }, match_expressions=[
        { key, op: In, values: ["x", "z"], },
        { ..in_empty, op: NotIn, },
      ]),
      [false, false, true],
    ),
  ]
  let empty = @moon_netpol.LabelSelector::new()
  for (selector, expected) in expressions {
    for i, labels in [Map([]), { "k": "" }, { "k": "x" }] {
      s.pods[0] = { ..s.pods[0], labels: Some(labels), }
      s.namespaces[0] = { ..s.namespaces[0], labels: Some(labels), }
      s.policies[0] = { ..s.policies[0], selector, egress: Some([]), }
      s.policies[1] = {
        ..s.policies[1],
        ingress: Some([
          {
            peers: [
              { namespace_selector: Some(empty), pod_selector: Some(selector), },
            ],
            ports: [],
          },
          {
            peers: [{ namespace_selector: Some(selector), pod_selector: None, }],
            ports: [],
          },
        ]),
      }
      let decision = @moon_netpol.evaluate_scoped(s, q)
      assert_eq(decision.egress.isolated(), expected[i])
      assert_eq(decision.ingress.allowed(), expected[i])
      assert_eq(
        decision.ingress.selected[0].matched_rules.length(),
        if expected[i] {
          2
        } else {
          0
        },
      )
    }
  }
}

///|
test "invalid requirements always checked even on unused peer of unused policy" {
  let s = two_spaces()
  let cases : Array[(@moon_netpol.Operator, Array[String], String)] = [
    (In, [], "values"),
    (NotIn, [], "values"),
    (Exists, [""], "values"),
    (DoesNotExist, ["x"], "values"),
    (In, ["ok", "bad!"], "values[1]"),
  ]
  let any = @moon_netpol.LabelSelector::new()
  for (op, values, field) in cases {
    let bad = @moon_netpol.LabelSelector::new(match_expressions=[
      { key: "role", op, values, },
    ])
    s.policies[0] = {
      ..s.policies[0],
      ingress: Some([
        {
          ports: [],
          peers: [
            { namespace_selector: Some(any), pod_selector: None, },
            { namespace_selector: Some(bad), pod_selector: None, },
          ],
        },
      ]),
    }
    guard @test.expect_error(() => {
        @moon_netpol.evaluate_scoped(s, red_to_blue())
      })
      is Invalid(at, _) else {
      fail("expected invalid input")
    }
    assert_eq(
      at,
      "doc[5].spec.ingress[0].from[1].namespaceSelector.matchExpressions[0].\{field}",
    )
  }
  let invalid = @moon_netpol.LabelSelector::new(match_expressions=[
    { key: "/bad", op: Exists, values: [], },
  ])
  assert_true(
    @test.expect_error(() => invalid.validate())
    is Invalid("selector.matchExpressions[0].key", _),
  )
}

///|
test "validation precedes queries even for empty snapshots and absent directions" {
  let s = two_spaces()
  let empty = { ..s, namespaces: [], pods: [], policies: [], }
  assert_true(
    @test.expect_error(() => @moon_netpol.evaluate_scoped_many(empty, []))
    is Incomplete("snapshot", _),
  )
  let q = { ..red_to_blue(), destination: scoped_id("red", "bad/p"), }
  assert_true(
    @test.expect_error(() => @moon_netpol.evaluate_scoped(s, q))
    is Invalid("query.destination.name", _),
  )
  s.policies[0] = { ..s.policies[0], ingress: None, }
  assert_true(
    @test.expect_error(() => @moon_netpol.evaluate_scoped(s, q))
    is Unsupported("doc[5].spec.policyTypes", _),
  )
  let legacy = example()
  legacy.policies[0] = { ..legacy.policies[0], ingress: None, egress: None, }
  assert_true(
    @test.expect_error(() => @moon_netpol.evaluate_many(legacy, []))
    is Unsupported(_, _),
  )
}
