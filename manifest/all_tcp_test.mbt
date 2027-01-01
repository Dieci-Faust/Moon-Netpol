///|
#derive(Eq)
priv enum TcpVariant {
  West
  Split
  Add80
  Swap
}

///|
fn tcp_change(before : Bool, after : Bool) -> @policy.PermissionChange {
  if before == after {
    Unchanged
  } else if before {
    Lost
  } else {
    Gained
  }
}

///|
fn check_tcp_counts(
  actual : @policy.PermissionCounts,
  before : Int32,
  gained : Int32,
  lost : Int32,
  total~ : Int32 = 786420,
) -> Unit raise {
  assert_eq(actual.before_allowed, before.to_int64())
  assert_eq(actual.after_allowed, (before + gained - lost).to_int64())
  assert_eq(actual.gained, gained.to_int64())
  assert_eq(actual.lost, lost.to_int64())
  assert_eq(actual.unchanged, (total - gained - lost).to_int64())
}

///|
// The loop bounds, pair order, peer memberships and numeric port predicates
// come from the hand table. Only the cursor into the output follows ranges.
fn check_tcp_domain(
  before : @policy.ClusterSnapshot,
  after : @policy.ClusterSnapshot,
  variant : TcpVariant,
) -> Unit raise {
  let report = @policy.compare_all_tcp(before, after)
  let mut cursor = 0
  let mut gained = 0
  let mut lost = 0
  let mut in_gained = 0
  let mut in_lost = 0
  let mut out_evidence = 0
  let mut in_evidence = 0
  let mut only = 0
  for i, pair in explicit_pairs(443) {
    // Source-major order AB AC AD BA BC BD CA CB CD DA DB DC.
    let from_a = i < 3
    let to_d = i == 2 || i == 5 || i == 8
    let old_peer = i == 2
    let new_peer = match variant {
      West => i == 8
      Split => to_d
      Add80 | Swap => old_peer
    }
    let mut first = 1
    for port in 1..<65536 {
      guard cursor < report.ranges.length() else {
        fail("missing pair \{i} port \{port}")
      }
      let span = report.ranges[cursor]
      let row = span.representative
      let https = port == 443
      let extra = variant == Add80 && port == 80
      let out = !from_a || (i == 2 && https)
      let old_in = !to_d || (old_peer && https)
      let new_in = !to_d || (new_peer && (https || extra))
      let old_allow = out && old_in
      let new_allow = out && new_in
      let out_diff = from_a && variant == Swap
      let in_diff = to_d && (variant == Swap || old_peer != new_peer || extra)
      let evidence_only = (out_diff || in_diff) && old_in == new_in
      if port == first {
        let q = { ..pair, port, }
        assert_eq(row.query, q)
        assert_true(span.last_port >= port && span.last_port <= 65535)
        assert_eq(row.before, @policy.evaluate_scoped(before, q))
        assert_eq(row.after, @policy.evaluate_scoped(after, q))
        assert_eq(row, @policy.compare_scoped_many(before, after, [q])[0])
        assert_eq(row.before.egress.isolated(), from_a)
        assert_eq(row.after.egress.isolated(), from_a)
        assert_eq(row.before.ingress.isolated(), to_d)
        assert_eq(row.after.ingress.isolated(), to_d)
        assert_false(
          row.egress.isolation_changed || row.ingress.isolation_changed,
        )
        assert_eq(row.access, tcp_change(old_allow, new_allow))
        assert_eq(row.ingress.access, tcp_change(old_in, new_in))
        assert_true(row.egress.access is Unchanged)
      }
      // Even a denied peer changes its miss reason at a port boundary.
      // A representative must never hide such a change inside its range.
      let lo = row.query.port
      guard (!(from_a || to_d) || https == (lo == 443)) &&
        (!to_d || variant != Add80 || (port == 80) == (lo == 80)) &&
        row.before.egress.allowed() == out &&
        row.after.egress.allowed() == out &&
        row.before.ingress.allowed() == old_in &&
        row.after.ingress.allowed() == new_in &&
        row.before.allowed() == old_allow &&
        row.after.allowed() == new_allow &&
        row.egress.evidence_changed == out_diff &&
        row.ingress.evidence_changed == in_diff &&
        row.evidence_only() == evidence_only else {
        fail("wrong TCP comparison at pair \{i} port \{port}")
      }
      if !old_allow && new_allow {
        gained += 1
      }
      if old_allow && !new_allow {
        lost += 1
      }
      if !old_in && new_in {
        in_gained += 1
      }
      if old_in && !new_in {
        in_lost += 1
      }
      if out_diff {
        out_evidence += 1
      }
      if in_diff {
        in_evidence += 1
      }
      if evidence_only {
        only += 1
      }
      if port == span.last_port {
        cursor += 1
        first = port + 1
      }
    }
    assert_eq(first, 65536)
  }
  assert_eq(cursor, report.ranges.length())
  assert_eq(cursor, if variant == Add80 { 28 } else { 22 })
  assert_eq(report.pairs, 12L)
  assert_eq(report.total, 786420L)
  assert_eq(report.representatives, if variant == Add80 { 60L } else { 36L })
  // Six selected directions per port, one policy and one rule in each version.
  assert_eq(report.evidence_units, if variant == Add80 { 120L } else { 72L })
  check_tcp_counts(report.access, 458746, gained, lost)
  check_tcp_counts(report.egress.access, 589816, 0, 0)
  check_tcp_counts(report.ingress.access, 589816, in_gained, in_lost)
  assert_eq(report.egress.isolation_changed, 0L)
  assert_eq(report.ingress.isolation_changed, 0L)
  assert_eq(report.egress.evidence_changed, out_evidence.to_int64())
  assert_eq(report.ingress.evidence_changed, in_evidence.to_int64())
  assert_eq(report.evidence_only, only.to_int64())
  assert_eq(report.same_access(), gained == 0 && lost == 0)
  let expected = match variant {
    West => (1, 1, 1, 1, 131068)
    Split => (2, 0, 2, 0, 131068)
    Add80 => (0, 0, 1, 0, 2)
    Swap => (0, 0, 0, 0, 327675)
  }
  assert_eq((gained, lost, in_gained, in_lost, only), expected)
}

///|
test "all TCP: four independent 786420-point oracles and complete range replay" {
  let base = cross_text()
  let before = @manifest.parse_cluster(base, complete=true)
  let docs = base.split("---\n").map(s => s.to_owned()).to_array()
  docs.swap(6, 7)
  let variants : Array[(TcpVariant, String)] = [
    (West, @fs.read_file_to_string("fixtures/cross-west.yaml")),
    (Split, @fs.read_file_to_string("fixtures/cross-split.yaml")),
    (Add80, base + "    - protocol: TCP\n      port: 80\n"),
    (Swap, docs.join("---\n")),
  ]
  for (variant, text) in variants {
    check_tcp_domain(
      before,
      @manifest.parse_cluster(text, complete=true),
      variant,
    )
  }
}
