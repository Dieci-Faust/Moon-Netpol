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
test "TCP output limit includes unchanged ranges and never returns a prefix" {
  let s = tcp_population(2)
  let ports = Array::makei(19999, i => tcp_exact((i + 1) * 2))
  let fresh = { ..s, policies: [tcp_gate(ports)], }
  let result = compare_all_tcp(s, fresh)
  assert_eq(result.ranges.length(), 40000)
  assert_eq(result.access.lost, 45536L)
  ports.push(tcp_exact(40000))
  let rejected = try compare_all_tcp(s, fresh) catch {
    Unsupported("tcp.ranges", _) => true
    _ => false
  } noraise {
    _ => false
  }
  assert_true(rejected, msg="range cap")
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
