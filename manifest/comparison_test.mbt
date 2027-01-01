///|
fn explicit_pairs(port : Int32) -> Array[@policy.ScopedQuery] {
  let a = cross_query().source
  let b = { ..a, name: "q", }
  let c = blue_query().source
  let d = cross_query().destination
  [
    (a, b),
    (a, c),
    (a, d),
    (b, a),
    (b, c),
    (b, d),
    (c, a),
    (c, b),
    (c, d),
    (d, a),
    (d, b),
    (d, c),
  ].map(pair => @policy.ScopedQuery::{
    source: pair.0,
    destination: pair.1,
    port,
  })
}

///|
test "two versions keep eight grants while exchanging two clients" {
  let base = cross_text()
  let pod_only = @fs.read_file_to_string("fixtures/cross-local.yaml").replace_all(
    old="\r\n",
    new="\n",
  )
  assert_eq(
    pod_only,
    base.replace(
      old="namespaceSelector: {matchLabels: {zone: east}}\n      ",
      new="",
    ),
  )
  let left = @manifest.parse_cluster(base, complete=true)
  let right = @manifest.parse_cluster(pod_only, complete=true)
  let queries = explicit_pairs(443)
  // Source-major A..D. Seven pairs see neither gate. Only A->D
  // passes both gates before, and only C->D enters D afterwards.
  let old = [
    false, false, true, true, true, false, true, true, false, true, true, true,
  ]
  let fresh = [
    false, false, false, true, true, false, true, true, true, true, true, true,
  ]
  let before = @policy.evaluate_scoped_many(left, queries)
  let after = @policy.evaluate_scoped_many(right, queries)
  let rows = @policy.compare_scoped_many(left, right, queries)
  let reverse = @policy.compare_scoped_many(right, left, queries)
  assert_eq(rows.length(), 12)
  for i, row in rows {
    assert_eq(row.query, queries[i])
    assert_eq(row.before.allowed(), old[i], msg="before access")
    assert_eq(row.after.allowed(), fresh[i], msg="after access")
    assert_eq(row.before, before[i])
    assert_eq(row.after, after[i])
    assert_eq(reverse[i].before, row.after)
    assert_eq(reverse[i].after, row.before)
    let expected : @policy.PermissionChange = match i {
      2 => Lost
      8 => Gained
      _ => Unchanged
    }
    assert_eq(row.access, expected, msg="access change")
    assert_eq(row.ingress.access, expected)
    assert_true(row.egress.access is Unchanged)
    assert_false(row.egress.isolation_changed || row.ingress.isolation_changed)
    assert_false(row.egress.evidence_changed || row.evidence_only())
    assert_eq(row.ingress.evidence_changed, i == 2 || i == 8)
    assert_eq(
      reverse[i].access,
      match i {
        2 => Gained
        8 => Lost
        _ => Unchanged
      },
    )
  }
  assert_eq(rows[2].before.egress.selected[0].location, "doc[7].spec")
  assert_eq(rows[2].after.ingress.selected[0].location, "doc[8].spec")
  assert_eq(rows[2].after.ingress.selected[0].missed_rules, [PeerMismatch(0)])
  assert_eq(rows[8].after.ingress.selected[0].matched_rules, [0])
  let again = @policy.compare_scoped_many(left, right, [
    queries[8],
    queries[2],
    queries[8],
  ])
  assert_eq(again, [rows[8], rows[2], rows[8]])
}

///|
test "compare separates permission, isolation, evidence and opposite side changes" {
  let base = cross_text()
  let left = @manifest.parse_cluster(base, complete=true)
  let docs = base.split("---\n").map(s => s.to_owned()).to_array()
  let port80 = docs[7] + "    - protocol: TCP\n      port: 80\n"
  let added = @manifest.parse_cluster(
    base.replace(old=docs[7], new=port80),
    complete=true,
  )
  let queries = explicit_pairs(80)
  let rows = @policy.compare_scoped_many(left, added, queries)
  for i, row in rows {
    assert_true(row.access is Unchanged)
    assert_eq(row.ingress.access, if i == 2 { Gained } else { Unchanged })
    assert_eq(row.evidence_only(), i == 5 || i == 8, msg="miss reasons")
  }
  assert_false(rows[2].before.allowed() || rows[2].after.allowed())
  assert_eq(rows[5].before.ingress.selected[0].missed_rules, [
    PeerAndPortMismatch(0),
  ])
  assert_eq(rows[5].after.ingress.selected[0].missed_rules, [PeerMismatch(0)])
  let old80 = @manifest.parse_cluster(
    base.replace(old="port: 443", new="port: 80"),
    complete=true,
  )
  let flip = @policy.compare_scoped_many(old80, added, [queries[2]])[0]
  assert_true(flip.egress.access is Lost && flip.ingress.access is Gained)
  assert_true(flip.access is Unchanged)
  assert_false(flip.evidence_only())
  let both = "namespaceSelector: {matchLabels: {zone: east}}\n      podSelector:"
  let split = @manifest.parse_cluster(
    base.replace(
      old=both,
      new="namespaceSelector: {matchLabels: {zone: east}}\n    - podSelector:",
    ),
    complete=true,
  )
  let https = explicit_pairs(443)
  let union = @policy.compare_scoped_many(left, split, https)
  for i, row in union {
    assert_eq(row.access, if i == 5 || i == 8 { Gained } else { Unchanged })
  }
  let removed = @manifest.parse_cluster(
    base.replace(old=docs[6] + "---\n", new=""),
    complete=true,
  )
  let drop = @policy.compare_scoped_many(left, removed, https)
  assert_true(drop[2].egress.isolation_changed)
  assert_true(drop[2].access is Unchanged && drop[2].after.allowed())
  assert_false(drop[2].evidence_only(), msg="isolation is not evidence only")
  assert_true(drop[0].access is Gained && drop[1].access is Gained)
  let no_ingress = @manifest.parse_cluster(
    base.replace(old="---\n" + docs[7], new=""),
    complete=true,
  )
  let opened = @policy.compare_scoped_many(left, no_ingress, https)
  assert_true(opened[2].ingress.isolation_changed)
  assert_false(opened[2].after.ingress.isolated() || opened[2].evidence_only())
  assert_true(opened[2].access is Unchanged)
  assert_true(opened[5].access is Gained && opened[8].access is Gained)
  docs.swap(6, 7)
  let swapped = @manifest.parse_cluster(docs.join("---\n"), complete=true)
  let moved = @policy.compare_scoped_many(left, swapped, https)
  for i, row in moved {
    assert_true(row.access is Unchanged)
    assert_eq(
      row.evidence_only(),
      i < 3 || i == 5 || i == 8,
      msg="location only",
    )
  }
  assert_eq(moved[2].after.egress.selected[0].location, "doc[8].spec")
  assert_eq(moved[2].after.ingress.selected[0].location, "doc[7].spec")
}
