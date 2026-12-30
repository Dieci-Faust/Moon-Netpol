///|
/// A/B = red/p, red/q. C/D = blue/p, blue/q. Each explicit rule pairs a
/// set of peer IDs with its port (0 means both test ports). The model never
/// inspects real selectors, labels, port ranges or production decisions.
priv struct M2ExpectedPolicy {
  policy : String
  subjects : String
  ingress : Array[(String, Int32)]?
  egress : Array[(String, Int32)]?
}

///|
fn m2_expectations() -> Array[M2ExpectedPolicy] {
  [
    {
      policy: "red/gate",
      subjects: "A",
      ingress: None,
      egress: Some([("D", 443), ("AB", 80)]),
    },
    {
      policy: "blue/gate",
      subjects: "D",
      ingress: Some([("A", 443), ("ABC", 80)]),
      egress: None,
    },
    {
      policy: "blue/extra",
      subjects: "CD",
      ingress: Some([]),
      egress: Some([("ABD", 443), ("BD", 0)]),
    },
    {
      policy: "red/extra",
      subjects: "A",
      ingress: Some([("ABCD", 443)]),
      egress: Some([("D", 80)]),
    },
    {
      policy: "red/base",
      subjects: "AB",
      ingress: Some([("C", 0)]),
      egress: Some([]),
    },
    {
      policy: "blue/base",
      subjects: "C",
      ingress: Some([("ABCD", 0)]),
      egress: Some([]),
    },
  ]
}

///|
fn m2_check_side(
  side : @moon_netpol.Side,
  expected : Array[M2ExpectedPolicy],
  order : Array[Int32],
  ingress : Bool,
  subject : String,
  other : String,
  port : Int32,
  msg : String,
) -> Bool raise {
  let mut selected = 0
  let mut granted = false
  for id in order {
    let row = expected[id]
    let direction = if ingress { row.ingress } else { row.egress }
    guard direction is Some(rules) && row.subjects.contains(subject) else {
      continue
    }
    assert_true(selected < side.selected.length(), msg~)
    let evidence = side.selected[selected]
    selected += 1
    assert_eq(evidence.policy, row.policy, msg~)
    assert_eq(evidence.location, "fixture-\{id}", msg~)
    let hits = []
    let misses : Array[@moon_netpol.RuleMiss] = []
    for j, rule in rules {
      let (members, number) = rule
      let wrong_port = number != 0 && number != port
      if !members.contains(other) {
        misses.push(
          if wrong_port {
            PeerAndPortMismatch(j)
          } else {
            PeerMismatch(j)
          },
        )
      } else if wrong_port {
        misses.push(PortMismatch(j))
      } else {
        granted = true
        hits.push(j)
      }
    }
    assert_eq(evidence.matched_rules.iter().to_array(), hits, msg~)
    assert_eq(evidence.missed_rules.iter().to_array(), misses, msg~)
  }
  assert_eq(side.selected.length(), selected, msg~)
  assert_eq(side.isolated(), selected > 0, msg~)
  let allowed = selected == 0 || granted
  assert_eq(side.allowed(), allowed, msg~)
  allowed
}

///|
fn m2_fixture() -> @moon_netpol.ClusterSnapshot raise @moon_netpol.Problem {
  let any = @moon_netpol.LabelSelector::new()
  let client = @moon_netpol.LabelSelector::new(match_labels={ "role": "client" })
  let api = @moon_netpol.LabelSelector::new(match_labels={ "role": "api" })
  let east = @moon_netpol.LabelSelector::new(match_labels={ "zone": "east" })
  let west = @moon_netpol.LabelSelector::new(match_expressions=[
    { key: "zone", op: In, values: ["west"], },
  ])
  let blue = @moon_netpol.LabelSelector::new(match_labels={
    "kubernetes.io/metadata.name": "blue",
  })
  let marked = @moon_netpol.LabelSelector::new(match_expressions=[
    { key: "mark", op: Exists, values: [], },
  ])
  let vacant = @moon_netpol.LabelSelector::new(match_expressions=[
    { key: "mark", op: DoesNotExist, values: [], },
  ])
  let active = @moon_netpol.LabelSelector::new(match_expressions=[
    { key: "mark", op: NotIn, values: ["stop"], },
  ])
  let empty = @moon_netpol.LabelSelector::new(
    match_labels={ "role": "client" },
    match_expressions=[
      { key: "mark", op: In, values: ["", ""], },
      { key: "mark", op: Exists, values: [], },
      { key: "mark", op: Exists, values: [], },
    ],
  )
  let http = @moon_netpol.Port::new(Tcp, Some(80))
  let https = @moon_netpol.Port::new(Tcp, Some(443))
  fn peer(
    ns : @moon_netpol.LabelSelector?,
    pod : @moon_netpol.LabelSelector?,
  ) -> @moon_netpol.Peer {
    { namespace_selector: ns, pod_selector: pod, }
  }
  fn id(namespace_name : String, name : String) -> @moon_netpol.NamespacedName {
    { namespace_name, name, }
  }
  let remote = peer(Some(west), Some(api))
  {
    complete: true,
    namespaces: [
      { name: "red", location: "red", labels: Some({ "zone": "east" }), },
      { name: "blue", location: "blue", labels: Some({ "zone": "west" }), },
    ],
    pods: [
      {
        id: id("red", "p"),
        labels: Some({ "role": "client", "mark": "" }),
        location: "A",
      },
      { id: id("red", "q"), labels: Some({ "role": "api" }), location: "B", },
      {
        id: id("blue", "p"),
        labels: Some({ "role": "client", "mark": "stop" }),
        location: "C",
      },
      { id: id("blue", "q"), labels: Some({ "role": "api" }), location: "D", },
    ],
    policies: [
      {
        id: id("red", "gate"),
        selector: client,
        location: "fixture-0",
        ingress: None,
        egress: Some([
          { peers: [remote], ports: [https], },
          { peers: [peer(None, Some(any))], ports: [http], },
        ]),
      },
      {
        id: id("blue", "gate"),
        selector: api,
        location: "fixture-1",
        ingress: Some([
          { peers: [peer(Some(east), Some(client))], ports: [https], },
          {
            peers: [peer(Some(east), None), peer(None, Some(client))],
            ports: [http],
          },
        ]),
        egress: None,
      },
      {
        id: id("blue", "extra"),
        selector: any,
        location: "fixture-2",
        ingress: Some([]),
        egress: Some([
          { peers: [peer(Some(any), Some(active))], ports: [https], },
          { peers: [peer(Some(any), Some(vacant))], ports: [], },
        ]),
      },
      {
        id: id("red", "extra"),
        selector: empty,
        location: "fixture-3",
        ingress: Some([{ peers: [], ports: [https], }]),
        egress: Some([{ peers: [remote], ports: [http], }]),
      },
      {
        id: id("red", "base"),
        selector: any,
        location: "fixture-4",
        ingress: Some([
          { peers: [peer(Some(blue), Some(marked))], ports: [http, https], },
        ]),
        egress: Some([]),
      },
      {
        id: id("blue", "base"),
        selector: marked,
        location: "fixture-5",
        ingress: Some([{ peers: [], ports: [], }]),
        egress: Some([]),
      },
    ],
  }
}

///|
test "M2 finite model: all policy subsets in forward and reverse order" {
  let fixture = m2_fixture()
  let expected = m2_expectations()
  assert_eq(expected.length(), fixture.policies.length())
  let ids = ["A", "B", "C", "D"]
  let queries : Array[@moon_netpol.ScopedQuery] = []
  let pairs : Array[(String, String)] = []
  for i, src in fixture.pods {
    for j, dst in fixture.pods {
      if i == j {
        continue
      }
      for port in [443, 80] {
        queries.push({ source: src.id, destination: dst.id, port, })
        pairs.push((ids[i], ids[j]))
      }
    }
  }
  let mut count = 0
  let subsets : Array[ReadOnlyArray[@moon_netpol.Decision]] = []
  for mask in 0..<64 {
    let indices = []
    for i in 0..<6 {
      if (mask & (1 << i)) != 0 {
        indices.push(i)
      }
    }
    let forward = []
    for reversed in [false, true] {
      let order = if reversed { indices.rev() } else { indices }
      let data = { ..fixture, policies: order.map(i => fixture.policies[i]), }
      let batch = @moon_netpol.evaluate_scoped_many(data, queries)
      assert_eq(batch.length(), queries.length())
      if !reversed {
        subsets.push(batch)
      }
      for i, query in queries {
        let (src, dst) = pairs[i]
        let msg = "mask=\{mask}, reversed=\{reversed}, \{src}->\{dst}:\{query.port}"
        let result = batch[i]
        let out = m2_check_side(
          result.egress,
          expected,
          order,
          false,
          src,
          dst,
          query.port,
          msg,
        )
        let incoming = m2_check_side(
          result.ingress,
          expected,
          order,
          true,
          dst,
          src,
          query.port,
          msg,
        )
        assert_eq(result.allowed(), out && incoming, msg~)
        assert_eq(@moon_netpol.evaluate_scoped(data, query), result, msg~)
        if reversed {
          assert_eq(result.allowed(), forward[i], msg~)
        } else {
          forward.push(result.allowed())
        }
        count += 1
      }
    }
  }
  assert_eq(count, 3072)
  // Independent property: once a direction is isolated and has a grant,
  // adding a policy cannot revoke that grant. An unisolated direction can
  // become isolated, so the property intentionally excludes that case.
  let mut edges = 0
  for mask, before in subsets {
    for bit in 0..<6 {
      let extended = mask | (1 << bit)
      if extended == mask {
        continue
      }
      edges += 1
      for i, result in before {
        let after = subsets[extended][i]
        if result.egress.isolated() && result.egress.allowed() {
          assert_true(after.egress.allowed())
        }
        if result.ingress.isolated() && result.ingress.allowed() {
          assert_true(after.ingress.allowed())
        }
      }
    }
  }
  assert_eq(edges, 192)
}
