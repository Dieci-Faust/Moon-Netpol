///|
/// Two namespaces, 64 Pods and 25 policies each. For each namespace order,
/// p0..p3 -> p4..p7 on TCP 443/80. Both sides always isolate. Only 443 can
/// pass, egress to p4..p6 (24 hits) and ingress from p0,p1 (16 hits).
/// The intersection is 2 orders * 2 clients * 3 servers = 12 of 64.
test "bench two namespaces sharing Pod and policy names" (it : @bench.T) {
  let clients : Array[Map[String, String]] = [
    { "role": "client", "tier": "green", "mark": "", "state": "ready" },
    { "role": "client", "tier": "blue", "mark": "x" },
    { "role": "client", "tier": "green", "mark": "", "state": "blocked" },
    { "role": "client", "tier": "red", "mark": "" },
  ]
  let accepted = LabelSelector::new(match_labels={ "role": "client" }, match_expressions=[
    { key: "tier", op: In, values: ["green", "blue"], },
    { key: "mark", op: Exists, values: [], },
    { key: "state", op: NotIn, values: ["blocked"], },
    { key: "retired", op: DoesNotExist, values: [], },
  ])
  let servers = LabelSelector::new(match_labels={ "role": "server" }, match_expressions=[
    { key: "quarantine", op: DoesNotExist, values: [], },
  ])
  let snapshot : ClusterSnapshot = {
    complete: true,
    namespaces: [],
    pods: [],
    policies: [],
  }
  let queries : Array[ScopedQuery] = []
  let https = Port::new(Tcp, Some(443))
  for (ns, other) in [("red", "blue"), ("blue", "red")] {
    snapshot.namespaces.push({
      name: ns,
      labels: Some({ "zone": ns }),
      location: ns,
    })
    for i in 0..<64 {
      let name = "p\{i}"
      let labels = match i {
        0..<=3 => clients[i]
        4..<=6 => { "role": "server" }
        7 => { "role": "server", "quarantine": "" }
        _ => { "role": name }
      }
      snapshot.pods.push({
        id: { namespace_name: ns, name, },
        labels: Some(labels),
        location: name,
      })
    }
    fn allow(selector : LabelSelector) -> Array[ScopedRule] {
      [
        {
          peers: [
            {
              namespace_selector: Some(
                LabelSelector::new(match_labels={ "zone": other }),
              ),
              pod_selector: Some(selector),
            },
          ],
          ports: [https],
        },
      ]
    }
    snapshot.policies.push({
      id: { namespace_name: ns, name: "out", },
      location: "out",
      selector: LabelSelector::new(match_labels={ "role": "client" }),
      ingress: None,
      egress: Some(allow(servers)),
    })
    snapshot.policies.push({
      id: { namespace_name: ns, name: "in", },
      location: "in",
      selector: LabelSelector::new(match_labels={ "role": "server" }),
      ingress: Some(allow(accepted)),
      egress: None,
    })
    for i in 8..<31 {
      let name = "p\{i}"
      snapshot.policies.push({
        id: { namespace_name: ns, name, },
        location: name,
        selector: LabelSelector::new(match_labels={ "role": name }),
        ingress: Some([]),
        egress: None,
      })
    }
    for i in 0..<4 {
      for j in 4..<8 {
        for port in [443, 80] {
          queries.push({
            source: { namespace_name: ns, name: "p\{i}", },
            destination: { namespace_name: other, name: "p\{j}", },
            port,
          })
        }
      }
    }
  }
  assert_eq(snapshot.pods.length(), 128)
  assert_eq(snapshot.policies.length(), 50)
  let rows = evaluate_scoped_many(snapshot, queries)
  assert_eq(rows.length(), 64)
  for i, q in queries {
    let out = q.port == 443 && q.destination.name != "p7"
    let incoming = q.port == 443 && q.source.name is ("p0" | "p1")
    assert_eq(
      rows[i].egress.selected[0].policy,
      "\{q.source.namespace_name}/out",
    )
    assert_eq(
      rows[i].ingress.selected[0].policy,
      "\{q.destination.namespace_name}/in",
    )
    assert_eq(rows[i].egress.allowed(), out)
    assert_eq(rows[i].ingress.allowed(), incoming)
    assert_eq(rows[i].allowed(), out && incoming)
    assert_eq(rows[i], evaluate_scoped(snapshot, q))
  }
  assert_eq(rows.filter(d => d.allowed()).length(), 12)
  let inputs = Array::makei(64, i => clients[i % 4])
  fn hits() -> Int32 {
    let mut score = 0
    for labels in inputs {
      if accepted.matches_labels(labels) {
        score += 1
      }
    }
    score
  }
  assert_eq(hits(), 32)
  it.bench(name="M2 single (443)", () => {
    it.keep(
      evaluate_scoped(snapshot, queries[0]) catch {
        _ => abort("single query failed")
      },
    )
  })
  it.bench(name="M2 64 single queries", () => {
    for q in queries {
      it.keep(
        evaluate_scoped(snapshot, q) catch {
          _ => abort("single query failed")
        },
      )
    }
  })
  it.bench(name="M2 one batch of 64", () => {
    it.keep(
      evaluate_scoped_many(snapshot, queries) catch {
        _ => abort("batch failed")
      },
    )
  })
  it.bench(name="M2 validation and indexing", () => {
    it.keep(snapshot.index() catch { _ => abort("index failed") })
  })
  it.bench(name="M2 64 selector matches (4 operators)", () => it.keep(hits()))
}
