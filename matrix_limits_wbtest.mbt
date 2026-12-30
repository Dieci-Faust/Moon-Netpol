///|
/// A is ingress-isolated with no grants. Only B -> A and C -> A must fail.
/// Both directions of every pair appear exactly once in source-major order.
test "matrix binds three Pods to the six source-major decisions" {
  let pairs = [
    ("a", "b", true),
    ("a", "c", true),
    ("b", "a", false),
    ("b", "c", true),
    ("c", "a", false),
    ("c", "b", true),
  ]
  let data : ClusterSnapshot = {
    complete: true,
    namespaces: [{ name: "demo", labels: Some({}), location: "demo", }],
    pods: ["a", "b", "c"].map(name => ScopedPod::{
      id: { namespace_name: "demo", name, },
      labels: Some({ "role": name }),
      location: name,
    }),
    policies: [
      {
        id: { namespace_name: "demo", name: "gate", },
        location: "gate",
        selector: LabelSelector::new(match_labels={ "role": "a" }),
        ingress: Some([]),
        egress: None,
      },
    ],
  }
  let rows = evaluate_matrix(data, 443)
  assert_eq(rows.length(), 6)
  for i, expected in pairs {
    let (source, destination, allowed) = expected
    let { query, decision, } = rows[i]
    assert_eq(query.source.qualified(), "demo/\{source}")
    assert_eq(
      query.destination.qualified(),
      "demo/\{destination}",
      msg="matrix destination",
    )
    assert_eq(query.port, 443)
    assert_false(decision.egress.isolated())
    assert_eq(decision.ingress.isolated(), !allowed)
    assert_eq(decision.allowed(), allowed)
  }
}

///|
/// 46,341 * 46,340 = 2,147,441,940 fits Int32.
/// 46,342 * 46,341 = 2,147,534,622 exceeds Int32.
/// Check arithmetic without allocating any cells before trying the public API.
test "reject oversized directed matrices before allocating result cells" {
  assert_eq(matrix_cell_count(0), 0)
  assert_eq(matrix_cell_count(1), 0)
  assert_eq(matrix_cell_count(46341), 2147441940)
  for n in [46342, 65536, 65537, 2147483647] {
    let rejected = try matrix_cell_count(n) catch {
      Unsupported("matrix", _) => true
      _ => false
    } noraise {
      _ => false
    }
    assert_true(rejected)
  }
  let known : Map[String, String] = Map([])
  let data : ClusterSnapshot = {
    complete: true,
    namespaces: [{ name: "demo", labels: Some(known), location: "demo", }],
    pods: Array::makei(46342, i => ScopedPod::{
      id: { namespace_name: "demo", name: "p\{i}", },
      labels: Some(known),
      location: "pod",
    }),
    policies: [],
  }
  let rejected = try evaluate_matrix(data, 443) catch {
    Unsupported("matrix", _) => true
    _ => false
  } noraise {
    _ => false
  }
  assert_true(rejected)
}
