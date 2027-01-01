///|
fn tcp_population(n : Int32) -> ClusterSnapshot {
  {
    complete: true,
    namespaces: [{ name: "demo", labels: Some({}), location: "ns", }],
    pods: Array::makei(n, i => ScopedPod::{
      id: { namespace_name: "demo", name: "p\{i}", },
      labels: Some({ "id": "\{i}" }),
      location: "pod\{i}",
    }),
    policies: [],
  }
}

///|
fn tcp_gate(ports : Array[Port], all~ : Bool = false) -> ScopedPolicy {
  {
    id: { namespace_name: "demo", name: "gate", },
    location: "gate.spec",
    selector: if all {
      LabelSelector::new()
    } else {
      LabelSelector::new(match_labels={ "id": "1" })
    },
    ingress: Some([{ peers: [], ports, }]),
    egress: None,
  }
}

///|
fn tcp_exact(n : Int32) -> Port raise Problem {
  Port::new(Tcp, Some(n))
}

///|
test "TCP endpoints, duplicate, adjacent and one-version ports, reversed order" {
  let s = tcp_population(2)
  let a = tcp_gate([tcp_exact(2), tcp_exact(1), tcp_exact(2)])
  let b = tcp_gate([tcp_exact(65535), tcp_exact(2)])
  let left = { ..s, policies: [a], }
  let right = { ..s, pods: [s.pods[1], s.pods[0]], policies: [b], }
  assert_eq(
    tcp_segments(left, right),
    [(1, 1), (2, 2), (3, 65534), (65535, 65535)],
    msg="port union",
  )
  let report = compare_all_tcp(left, right)
  assert_eq(
    tcp_segments(right, left),
    tcp_segments(left, right),
    msg="port union",
  )
  assert_eq(report.total, 131070L)
  assert_eq(report.representatives, 8L)
  assert_eq(report.ranges.length(), 5, msg="merge evidence")
  assert_eq(report.access.gained, 1L)
  assert_eq(report.access.lost, 1L)
  assert_eq(report.ingress.evidence_changed, 2L)
  assert_eq(report.ranges[0].representative.access, Lost)
  assert_eq(report.ranges[3].representative.access, Gained)
  assert_false(report.same_access(), msg="equal totals")
  let reverse = compare_all_tcp(right, left)
  assert_eq(reverse.ranges.length(), 5, msg="merge evidence")
  assert_eq(reverse.ranges[0].last_port, 65535)
  for i in 0..<4 {
    let forward = report.ranges[i].representative
    let backward = reverse.ranges[i + 1].representative
    assert_eq(forward.query, backward.query)
    assert_eq(forward.before, backward.after)
    assert_eq(forward.after, backward.before)
  }
  let any = tcp_gate([tcp_exact(2), Port::new(Tcp, None)])
  let unlimited = compare_all_tcp(s, { ..s, policies: [any], })
  assert_eq(unlimited.representatives, 6L)
  assert_eq(unlimited.ranges.length(), 2)
  assert_eq(unlimited.ingress.isolation_changed, 65535L, msg="isolation weight")
  assert_eq(unlimited.evidence_only, 0L)
  assert_true(unlimited.same_access())
  let empty = compare_all_tcp({ ..s, policies: [any], }, {
    ..s,
    policies: [tcp_gate([])],
  })
  assert_eq(empty.ingress.evidence_changed, 0L)
  assert_true(empty.same_access())
}

///|
test "all 65535 ports are singletons and the complement is empty" {
  let s = tcp_population(2)
  let ports = Array::makei(65535, i => tcp_exact(i + 1))
  let all = { ..s, policies: [tcp_gate(ports)], }
  let segments = tcp_segments(s, all)
  assert_eq(segments.length(), 65535)
  for i, seg in segments {
    guard seg == (i + 1, i + 1) else { fail("incorrect singleton") }
  }
  let report = compare_all_tcp(s, all)
  assert_eq(report.representatives, 131070L)
  assert_eq(report.access.after_allowed, 131070L)
  assert_eq(report.ranges.length(), 2)
  assert_eq(report.ranges[0].last_port, 65535)
  assert_true(report.same_access())
}

///|
test "one policy can have different ingress and egress ports" {
  let s = tcp_population(2)
  let incoming = tcp_gate([tcp_exact(443)])
  let both = {
    ..incoming,
    egress: Some([{ peers: [], ports: [tcp_exact(80)], }]),
  }
  let left = { ..s, policies: [both], }
  let right = { ..s, policies: [incoming], }
  let report = compare_all_tcp(left, right)
  assert_eq(report.representatives, 10L, msg="two directions")
  assert_eq(report.ranges.length(), 6, msg="two directions")
  assert_eq(report.evidence_units, 30L)
  assert_eq(report.access.gained, 65534L, msg="two directions")
  assert_eq(report.access.lost, 0L)
  assert_eq(report.egress.access.gained, 65534L)
  assert_eq(report.egress.isolation_changed, 65535L)
  assert_eq(report.ingress.evidence_changed, 0L)
  assert_eq(report.evidence_only, 0L)
  for span in report.ranges {
    let row = span.representative
    assert_eq(
      row,
      compare_scoped_many(left, right, [row.query])[0],
      msg="two directions",
    )
  }
}

///|
test "zero and one Pod domains still require two valid fixed snapshots" {
  let empty = tcp_population(0)
  let one = tcp_population(1)
  for s in [empty, one] {
    let report = compare_all_tcp(s, s)
    assert_eq(report.total, 0L)
    assert_true(report.same_access() && report.ranges.is_empty())
    let rejected = try compare_all_tcp(s, { ..s, complete: false, }) catch {
      Incomplete("after.snapshot", _) => true
      _ => false
    } noraise {
      _ => false
    }
    assert_true(rejected)
  }
  let mismatch = try compare_all_tcp(empty, one) catch {
    Unsupported("after.pod0.name", _) => true
    _ => false
  } noraise {
    _ => false
  }
  assert_true(mismatch)
  let large = tcp_population(201)
  let refused = try compare_all_tcp(large, large) catch {
    Unsupported("tcp.ranges", _) => true
    _ => false
  } noraise {
    _ => false
  }
  assert_true(refused)
}

///|
test "TCP query and evidence ceilings include equality before coalescing" {
  let s = tcp_population(5)
  let ports = Array::makei(9999, i => tcp_exact(i + 1))
  let policy = tcp_gate(ports, all=true)
  let next = { ..s, policies: [policy], }
  let result = compare_all_tcp(s, next)
  assert_eq(result.representatives, 200000L)
  assert_eq(result.evidence_units, 400000L)
  assert_eq(result.ranges.length(), 40)
  assert_eq(result.access.lost, 1110720L)
  assert_eq(result.ingress.isolation_changed, 1310700L)
  let extra = {
    ..policy,
    id: { namespace_name: "demo", name: "more", },
    ingress: Some([]),
  }
  let evidence = try
    compare_all_tcp(s, { ..next, policies: [policy, extra], })
  catch {
    Unsupported("tcp.evidence", _) => true
    _ => false
  } noraise {
    _ => false
  }
  assert_true(evidence, msg="evidence cap")
  ports.push(tcp_exact(10000))
  let queries = try compare_all_tcp(s, next) catch {
    Unsupported("tcp.queries", _) => true
    _ => false
  } noraise {
    _ => false
  }
  assert_true(queries, msg="query cap")
}

///|
// Hand-built evidence for "demo/gate" selecting p1 only. In the scale
// cases all rules match together, or the single new rule misses its port.
fn tcp_expected_gate(hits : Int32) -> Side {
  {
    selected: [
      {
        policy: "demo/gate",
        location: "gate.spec",
        matched_rules: ReadOnlyArray::makei(hits, i => i),
        missed_rules: if hits == 0 {
          [PortMismatch(0)]
        } else {
          []
        },
      },
    ],
  }
}

///|
fn check_tcp_span(
  span : TcpComparisonRange,
  source : NamespacedName,
  destination : NamespacedName,
  port : Int32,
  last : Int32,
  old_gate : Side,
  new_gate : Side,
) -> Unit raise {
  let row = span.representative
  let open : Side = { selected: [], }
  assert_eq(row.query, { source, destination, port, })
  assert_eq(span.last_port, last)
  assert_eq(row.before, { egress: open, ingress: old_gate, })
  assert_eq(row.after, { egress: open, ingress: new_gate, })
}

///|
test "TCP scale: isolate representative and evidence budgets by adding one port" {
  // Only p1 has an ingress policy. Replace m unrestricted rules with
  // one on 1..k. Each source contributes m + 3 entries per segment.
  let open : Side = { selected: [], }
  let hit = tcp_expected_gate(1)
  let miss = tcp_expected_gate(0)
  let cases = [
    (5, 1, 9998, None),
    (5, 1, 9999, Some("tcp.queries")),
    (3, 1, 33332, Some("tcp.queries")), // 199998 → 200004 representatives
    (2, 5, 49999, Some("tcp.evidence")),
    (2, 4, 57141, Some("tcp.evidence")), // 57143 × 7 = 400001 after adding one
  ]
  for (n, m, k, limit) in cases {
    let s = tcp_population(n)
    let old = {
      ..tcp_gate([]),
      ingress: Some(Array::make(m, { peers: [], ports: [], })),
    }
    let before = { ..s, policies: [old], }
    let ports = Array::makei(k, i => tcp_exact(i + 1))
    let after = { ..s, policies: [tcp_gate(ports)], }
    let report = compare_all_tcp(before, after)
    let pairs = n * (n - 1)
    assert_eq(report.total, (pairs * 65535).to_int64())
    assert_eq(report.representatives, (pairs * (k + 1)).to_int64())
    assert_eq(report.evidence_units, ((n - 1) * (m + 3) * (k + 1)).to_int64())
    let lost = ((n - 1) * (65535 - k)).to_int64()
    let only = if m == 1 { 0L } else { ((n - 1) * k).to_int64() }
    assert_eq(report.access.lost, lost)
    assert_eq(report.evidence_only, only)
    assert_eq(report.ingress.evidence_changed, only + lost)
    assert_eq(report.ingress.isolation_changed, 0L)
    let spans = report.ranges
    let previous = tcp_expected_gate(m)
    let mut cursor = 0
    for i, src in s.pods {
      for j, dst in s.pods {
        if i == j {
          continue
        }
        let (a, b) = (src.id, dst.id)
        if j == 1 {
          check_tcp_span(spans[cursor], a, b, 1, k, previous, hit)
          cursor += 1
          check_tcp_span(spans[cursor], a, b, k + 1, 65535, previous, miss)
        } else {
          check_tcp_span(spans[cursor], a, b, 1, 65535, open, open)
        }
        cursor += 1
      }
    }
    assert_eq(spans.length(), cursor)
    if limit is Some(limit) {
      ports.push(tcp_exact(k + 1))
      let rejected = try compare_all_tcp(before, after) catch {
        Unsupported(path, _) => path == limit
        _ => false
      } noraise {
        _ => false
      }
      assert_true(rejected, msg="expected \{limit} after port \{k + 1}")
    }
  }
}

///|
test "TCP output limit includes unchanged ranges and never returns a prefix" {
  let s = tcp_population(2)
  let ports = Array::makei(19997, i => tcp_exact((i + 1) * 2))
  let fresh = { ..s, policies: [tcp_gate(ports)], }
  let a = s.pods[0].id
  let b = s.pods[1].id
  let open : Side = { selected: [], }
  let hit = tcp_expected_gate(1)
  let miss = tcp_expected_gate(0)
  for k in [19998, 19999] {
    ports.push(tcp_exact(2 * k))
    let result = compare_all_tcp(s, fresh)
    let segments = 2 * k + 1
    assert_eq(result.total, 131070L)
    assert_eq(result.representatives, (2 * segments).to_int64())
    assert_eq(result.evidence_units, (2 * segments).to_int64())
    assert_eq(result.ranges.length(), segments + 1)
    assert_eq(result.access.lost, (65535 - k).to_int64())
    for p in 1..<segments {
      let expected = if p % 2 == 0 { hit } else { miss }
      check_tcp_span(result.ranges[p - 1], a, b, p, p, open, expected)
    }
    check_tcp_span(result.ranges[2 * k], a, b, segments, 65535, open, miss)
    check_tcp_span(result.ranges[segments], b, a, 1, 65535, open, open)
  }
  // The final endpoint adds only one record. An interior port adds two.
  for extra in [65535, 40000] {
    ports.push(tcp_exact(extra))
    let rejected = try compare_all_tcp(s, fresh) catch {
      Unsupported("tcp.ranges", _) => true
      _ => false
    } noraise {
      _ => false
    }
    assert_true(rejected, msg="range cap")
    ignore(ports.pop())
  }
}

///|
test "TCP counts are wide and multiplication is bounded before expansion" {
  for n in [448, 65537, 2147483647] {
    let rejected = try tcp_pair_count(n, 65535) catch {
      Unsupported("tcp.queries", _) => true
      _ => false
    } noraise {
      _ => false
    }
    assert_true(rejected)
  }
  let s = tcp_population(182)
  let report = compare_all_tcp(s, s)
  assert_eq(report.pairs, 32942L)
  assert_eq(report.total, 2158853970L)
  assert_eq(report.access.unchanged, report.total)
  assert_eq(report.access.before_allowed, report.total)
  assert_true(report.same_access())
}
