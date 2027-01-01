///|
// States are specified independently in docs/m2-6-1.md. Neither the policy
// matcher nor any Decision/Side method supplies the expected transitions.
fn gate_states(out : Int32, incoming : Int32) -> @moon_netpol.ClusterSnapshot {
  let s = two_spaces()
  let policies = []
  for i, state in [out, incoming] {
    if state == 0 {
      continue
    }
    let rules : Array[@moon_netpol.ScopedRule] = if state == 1 {
      []
    } else {
      [{ peers: [], ports: [], }]
    }
    policies.push({
      ..s.policies[i],
      egress: if i == 0 {
        Some(rules)
      } else {
        None
      },
      ingress: if i == 1 {
        Some(rules)
      } else {
        None
      },
    })
  }
  { ..s, policies, }
}

///|
test "comparison independent two-sided permission and isolation table" {
  fn expected(a : Bool, b : Bool) -> @moon_netpol.PermissionChange {
    if a == b {
      Unchanged
    } else if a {
      Lost
    } else {
      Gained
    }
  }
  let q = red_to_blue()
  for i in 0..<9 {
    let (e1, i1) = (i / 3, i % 3)
    let left = gate_states(e1, i1)
    for j in 0..<9 {
      let (e2, i2) = (j / 3, j % 3)
      let right = gate_states(e2, i2)
      let row = @moon_netpol.compare_scoped_many(left, right, [q])[0]
      let tag = "states=\{i},\{j}"
      assert_eq(
        row.access,
        expected(e1 != 1 && i1 != 1, e2 != 1 && i2 != 1),
        msg=tag,
      )
      for (change, a, b) in [(row.egress, e1, e2), (row.ingress, i1, i2)] {
        assert_eq(change.access, expected(a != 1, b != 1), msg=tag)
        assert_eq(change.isolation_changed, (a == 0) != (b == 0), msg=tag)
        assert_eq(change.evidence_changed, a != b, msg=tag)
      }
      assert_false(row.evidence_only(), msg=tag)
    }
  }
}

///|
test "comparison retains ordered evidence including policy identity" {
  let s = two_spaces()
  let q = red_to_blue()
  let a = s.policies[1]
  let b = { ..a, id: scoped_id("blue", "other"), }
  let left = { ..s, policies: [a, b], }
  let right = { ..s, policies: [b, a], }
  let rows = @moon_netpol.compare_scoped_many(left, right, [q])
  left.policies.clear()
  right.policies.clear()
  assert_true(rows[0].evidence_only())
  assert_eq(rows[0].before.ingress.selected.map(e => e.policy), [
    "blue/p", "blue/other",
  ])
  assert_eq(rows[0].after.ingress.selected.map(e => e.policy), [
    "blue/other", "blue/p",
  ])
}

///|
test "comparison pairs all identities by name and effective labels" {
  let left = two_spaces()
  let right = two_spaces()
  let q = red_to_blue()
  right.namespaces[0] = {
    ..right.namespaces[0],
    labels: Some({ "kubernetes.io/metadata.name": "red" }),
    location: "moved",
  }
  left.pods[0] = { ..left.pods[0], labels: Some({ "a": "", "b": "1" }), }
  right.pods[0] = {
    ..right.pods[0],
    labels: Some({ "b": "1", "a": "" }),
    location: "other",
  }
  right.namespaces.swap(0, 1)
  right.pods.swap(0, 1)
  let row = @moon_netpol.compare_scoped_many(left, right, [q])[0]
  assert_eq(row.before, row.after)
  assert_true(row.access is Unchanged)
  assert_false(row.evidence_only())
  assert_true(left.namespaces[0].labels.unwrap().is_empty())
  assert_true(@moon_netpol.compare_scoped_many(left, right, []).is_empty())
  right.pods[1] = { ..right.pods[1], labels: Some({ "b": "1" }), }
  assert_true(
    @test.expect_error(() => @moon_netpol.compare_scoped_many(left, right, []))
    is Unsupported("after.other.labels", _),
  )
}

///|
test "comparison rejects changes outside the query even for empty batches" {
  let s = two_spaces()
  let q = red_to_blue()
  let extra : @moon_netpol.Namespace = {
    name: "unused",
    labels: Some({}),
    location: "third",
  }
  let pod : @moon_netpol.ScopedPod = {
    id: scoped_id("blue", "extra"),
    labels: Some({}),
    location: "unused",
  }
  let ns = { ..s, namespaces: [..s.namespaces, extra], }
  let more = { ..s, pods: [..s.pods, pod], }
  let renamed = { ..pod, id: scoped_id("red", "extra"), }
  let other = { ..s, pods: [..s.pods, renamed], }
  let new_pod = { ..pod, labels: Some({ "extra": "" }), }
  let new_ns = { ..extra, labels: Some({ "zone": "south" }), }
  for
    (a, b) in [
      (s, ns),
      (s, more),
      (more, other),
      (more, { ..s, pods: [..s.pods, new_pod], }),
      (ns, { ..s, namespaces: [..s.namespaces, new_ns], }),
      (
        ns,
        { ..s, namespaces: [..s.namespaces, { ..extra, name: "another", }], },
      ),
    ] {
    for (left, right) in [(a, b), (b, a)] {
      for queries in [[], [q]] {
        guard @test.expect_error(() => {
            @moon_netpol.compare_scoped_many(left, right, queries)
          })
          is Unsupported(_, reason) else {
          fail("expected snapshot mismatch")
        }
        assert_true(reason.contains("snapshot mismatch"))
      }
    }
  }
}

///|
test "comparison validates both snapshots before queries and preserves Problem" {
  let s = two_spaces()
  let q = red_to_blue()
  let invalid = { ..q, port: 0, }
  let missing = { ..q, destination: scoped_id("blue", "missing"), }
  let self_query = { ..q, source: q.destination, }
  let unknown = { ..s.pods[1], id: scoped_id("blue", "unused"), labels: None, }
  let incomplete = { ..s, pods: [..s.pods, unknown], }
  assert_true(
    @test.expect_error(() => {
      @moon_netpol.compare_scoped_many({ ..s, complete: false, }, s, [invalid])
    })
    is Incomplete("before.snapshot", _),
  )
  assert_true(
    @test.expect_error(() => {
      @moon_netpol.compare_scoped_many(s, incomplete, [invalid])
    })
    is Incomplete("after.blue/p.labels", _),
  )
  let bad = {
    ..s.namespaces[1],
    labels: Some({ "kubernetes.io/metadata.name": "red" }),
  }
  assert_true(
    @test.expect_error(() => {
      @moon_netpol.compare_scoped_many(
        s,
        { ..s, namespaces: [s.namespaces[0], bad], },
        [],
      )
    })
    is Invalid("after.blue.labels.kubernetes.io/metadata.name", _),
  )
  let unsupported = { ..s.policies[1], ingress: None, }
  assert_true(
    @test.expect_error(() => {
      @moon_netpol.compare_scoped_many({ ..s, policies: [unsupported], }, s, [])
    })
    is Unsupported("before.doc[6].spec.policyTypes", _),
  )
  assert_true(
    @test.expect_error(() => {
      @moon_netpol.compare_scoped_many(s, s, [q, invalid])
    })
    is Invalid("queries[1].port", _),
  )
  assert_true(
    @test.expect_error(() => {
      @moon_netpol.compare_scoped_many(s, s, [q, self_query])
    })
    is Unsupported("queries[1]", _),
  )
  assert_true(
    @test.expect_error(() => {
      @moon_netpol.compare_scoped_many(s, s, [q, missing])
    })
    is Incomplete("queries[1].destination", _),
  )
}
