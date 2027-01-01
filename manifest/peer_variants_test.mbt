///|
fn green_documents() -> String {
  (
    #|---
    #|apiVersion: v1
    #|kind: Namespace
    #|metadata: {name: green, labels: {zone: west}}
    #|---
    #|apiVersion: v1
    #|kind: Pod
    #|metadata: {namespace: green, name: p, labels: {role: client}}
  )
}

///|
test "west, local and split peers differ even when grant counts agree" {
  let original = cross_text()
  let west = @fs.read_file_to_string("fixtures/cross-west.yaml").replace_all(
    old="\r\n",
    new="\n",
  )
  let split = @fs.read_file_to_string("fixtures/cross-split.yaml").replace_all(
    old="\r\n",
    new="\n",
  )
  let pod_only = @fs.read_file_to_string("fixtures/cross-local.yaml").replace_all(
    old="\r\n",
    new="\n",
  )
  let east = "namespaceSelector: {matchLabels: {zone: east}}"
  assert_eq(
    west,
    original.replace(
      old=east,
      new="namespaceSelector: {matchLabels: {zone: west}}",
    ),
  )
  assert_eq(
    split,
    original.replace(
      old=east + "\n      podSelector:",
      new=east + "\n    - podSelector:",
    ),
  )
  let base = @manifest.parse_cluster(original, complete=true)
  let queries = explicit_pairs(443)
  for (doc, union) in [(west, false), (pod_only, false), (split, true)] {
    let next = @manifest.parse_cluster(doc, complete=true)
    let results = @policy.compare_scoped_many(base, next, queries)
    let reverse = @policy.compare_scoped_many(next, base, queries)
    let old = @policy.evaluate_scoped_many(base, queries)
    let fresh = @policy.evaluate_scoped_many(next, queries)
    for i, row in results {
      let expected : @policy.PermissionChange = match (i, union) {
        (2, false) => Lost
        (5, true) | (8, _) => Gained
        _ => Unchanged
      }
      assert_eq(row.access, expected)
      assert_eq(row.ingress.access, expected)
      assert_true(row.egress.access is Unchanged)
      assert_eq(row.before, old[i])
      assert_eq(row.after, fresh[i])
      assert_eq(reverse[i].before, row.after)
      assert_eq(reverse[i].after, row.before)
      if expected != Unchanged {
        let traces = [
          row.before.ingress.selected[0],
          row.after.ingress.selected[0],
        ]
        for j, e in traces {
          assert_eq(e.location, "doc[8].spec")
          assert_eq(e.policy, "blue/gate")
          if (j == 0) == (expected == Lost) {
            assert_eq(e.matched_rules, [0])
          } else {
            assert_eq(e.missed_rules, [PeerMismatch(0)])
          }
        }
      }
    }
  }
  let extra = green_documents()
  let three = @manifest.parse_cluster(original + extra, complete=true)
  let q = { ..queries[2], source: { namespace_name: "green", name: "p", }, }
  assert_true(
    @test.expect_error(() => @policy.compare_scoped_many(base, three, [q]))
    is Unsupported(_, _),
  )
  for (doc, gained) in [(west, true), (pod_only, false), (split, false)] {
    let next = @manifest.parse_cluster(doc + extra, complete=true)
    let row = @policy.compare_scoped_many(three, next, [q])[0]
    assert_eq(
      row.access,
      if gained {
        Gained
      } else {
        Unchanged
      },
      msg="green client",
    )
    assert_eq(row.before.ingress.selected[0].missed_rules, [PeerMismatch(0)])
    assert_eq(row.after.ingress.selected[0].location, "doc[8].spec")
    assert_true(row.before.egress.allowed() && row.after.egress.allowed())
    assert_false(row.before.allowed())
    assert_eq(row.after.allowed(), gained)
    if gained {
      assert_eq(row.after.ingress.selected[0].matched_rules, [0])
    } else {
      assert_eq(row.before, row.after)
    }
  }
}
