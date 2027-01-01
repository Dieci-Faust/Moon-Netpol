///|
// No selector, port planner or single-query evaluator supplies the oracle.
// Both gates have one rule. A miss has three distinct observable reasons.
fn green_side_ok(
  side : @policy.Side,
  isolated : Bool,
  peer : Bool,
  https : Bool,
  egress~ : Bool,
) -> Bool {
  guard side.isolated() == isolated &&
    side.allowed() == (!isolated || (peer && https)) else {
    return false
  }
  guard isolated else { return side.selected.is_empty() }
  guard side.selected.length() == 1 else { return false }
  let e = side.selected[0]
  if egress {
    guard e.policy == "red/gate" && e.location == "doc[7].spec" else {
      return false
    }
  } else {
    guard e.policy == "blue/gate" && e.location == "doc[8].spec" else {
      return false
    }
  }
  if peer && https {
    return e.matched_rules.length() == 1 &&
      e.matched_rules[0] == 0 &&
      e.missed_rules.is_empty()
  }
  guard e.matched_rules.is_empty() && e.missed_rules.length() == 1 else {
    return false
  }
  match (peer, https, e.missed_rules[0]) {
    (true, false, PortMismatch(0))
    | (false, true, PeerMismatch(0))
    | (false, false, PeerAndPortMismatch(0)) => true
    _ => false
  }
}

///|
test "all TCP: green distinguishes local, west and split at every port" {
  let ids : Array[@policy.NamespacedName] = [
    { namespace_name: "red", name: "p", },
    { namespace_name: "red", name: "q", },
    { namespace_name: "blue", name: "p", },
    { namespace_name: "blue", name: "q", },
    { namespace_name: "green", name: "p", },
  ]
  let original = cross_text()
  let extra = green_documents()
  let base = @manifest.parse_cluster(original + extra, complete=true)
  let four = @manifest.parse_cluster(original, complete=true)
  assert_true(
    @test.expect_error(() => @policy.compare_all_tcp(four, base))
    is Unsupported("after.doc[9].metadata.name", _),
  )
  // Hand-listed source indices admitted to blue/q at 443 (docs/design.md).
  for
    (variant, sources, gained, lost) in [
      ("local", [2], 1, 1),
      ("west", [2, 4], 2, 1),
      ("split", [0, 1, 2], 2, 0),
    ] {
    let text = @fs.read_file_to_string("fixtures/cross-\{variant}.yaml")
    let next = @manifest.parse_cluster(text + extra, complete=true)
    let report = @policy.compare_all_tcp(base, next)
    let mut cursor = 0
    let mut covered = 0
    for i, source in ids {
      for j, destination in ids {
        if i == j {
          continue
        }
        let out = i == 0
        let incoming = j == 3
        let old_peer = i == 0
        let new_peer = sources.contains(i)
        let changed = incoming && old_peer != new_peer
        // Even a peer that always fails has a different miss reason at 443.
        let expected = if out || incoming {
          [(1, 442), (443, 443), (444, 65535)]
        } else {
          [(1, 65535)]
        }
        for (lo, hi) in expected {
          let context = "\{variant} pair \{i}->\{j} at \{lo}"
          assert_true(cursor < report.ranges.length(), msg=context)
          let span = report.ranges[cursor]
          let row = span.representative
          assert_eq(row.query, { source, destination, port: lo, }, msg=context)
          assert_eq(span.last_port, hi, msg=context)
          cursor += 1
          for port in lo..<(hi + 1) {
            let https = port == 443
            let outgoing = !out || (incoming && https)
            let old_in = !incoming || (old_peer && https)
            let new_in = !incoming || (new_peer && https)
            let old = outgoing && old_in
            let fresh = outgoing && new_in
            guard green_side_ok(
                row.before.egress,
                out,
                incoming,
                https,
                egress=true,
              ) &&
              green_side_ok(row.after.egress, out, incoming, https, egress=true) &&
              green_side_ok(
                row.before.ingress,
                incoming,
                old_peer,
                https,
                egress=false,
              ) &&
              green_side_ok(
                row.after.ingress,
                incoming,
                new_peer,
                https,
                egress=false,
              ) &&
              row.before.allowed() == old &&
              row.after.allowed() == fresh &&
              row.access == tcp_change(old, fresh) &&
              row.egress.access == Unchanged &&
              row.ingress.access == tcp_change(old_in, new_in) &&
              !row.egress.isolation_changed &&
              !row.ingress.isolation_changed &&
              !row.egress.evidence_changed &&
              row.ingress.evidence_changed == changed &&
              row.evidence_only() == (changed && !https) else {
              fail("wrong green comparison: \{context}, port \{port}")
            }
            covered += 1
          }
        }
      }
    }
    assert_eq(covered, 1310700)
    assert_eq(cursor, 34)
    assert_eq(report.ranges.length(), cursor)
    assert_eq(report.pairs, 20L)
    assert_eq(report.total, 1310700L)
    assert_eq(report.representatives, 60L)
    assert_eq(report.evidence_units, 96L)
    check_tcp_counts(report.access, 851956, gained, lost, total=covered)
    check_tcp_counts(report.egress.access, 1048561, 0, 0, total=covered)
    check_tcp_counts(
      report.ingress.access,
      1048561,
      gained,
      lost,
      total=covered,
    )
    assert_eq(report.egress.isolation_changed, 0L)
    assert_eq(report.ingress.isolation_changed, 0L)
    assert_eq(report.egress.evidence_changed, 0L)
    assert_eq(
      report.ingress.evidence_changed,
      ((gained + lost) * 65535).to_int64(),
    )
    assert_eq(report.evidence_only, ((gained + lost) * 65534).to_int64())
    assert_false(report.same_access())
  }
}
