///|
test "the fixture explains each miss and distinguishes an empty direction" {
  let data = example()
  let http = @moon_netpol.evaluate(data, "web", "api", 80)
  assert_false(http.allowed())
  let ingress : ReadOnlyArray[@moon_netpol.Evidence] = http.ingress.selected
  assert_true(ingress[0].has_rules())
  assert_eq(ingress[0].missed_rules, [PortMismatch(0)])
  assert_eq(ingress[1].missed_rules, [PeerAndPortMismatch(0)])
  let batch = @moon_netpol.evaluate(data, "batch", "api", 443)
  assert_false(batch.egress.selected[0].has_rules())
  assert_eq(batch.egress.selected[0].missed_rules, [])
  assert_eq(batch.ingress.selected[0].missed_rules, [PeerMismatch(0)])
  let hits : ReadOnlyArray[Int32] = batch.ingress.selected[1].matched_rules
  assert_eq(hits, [0])
  assert_eq(batch.ingress.selected[1].missed_rules, [])
}

///|
test "batch reuses selection but changes peers, ports and directions" {
  let data = example()
  let queries : Array[@moon_netpol.Query] = [
    { source: "web", destination: "api", port: 443, },
    { source: "batch", destination: "api", port: 443, },
    { source: "batch", destination: "web", port: 443, },
    { source: "api", destination: "batch", port: 443, },
    { source: "web", destination: "api", port: 80, },
    { source: "web", destination: "api", port: 443, },
  ]
  let results : ReadOnlyArray[@moon_netpol.Decision] = @moon_netpol.evaluate_many(
    data, queries,
  )
  assert_eq(results.map(d => d.allowed()), [
    true, false, false, true, false, true,
  ])
  for i, q in queries {
    assert_eq(
      results[i],
      @moon_netpol.evaluate(data, q.source, q.destination, q.port),
    )
  }
  assert_eq(results[0], results[5])
  assert_true(@moon_netpol.evaluate_many(data, []).is_empty())
}

///|
test "results do not alias mutable inputs or leak cached selection between calls" {
  let data = example()
  let queries : Array[@moon_netpol.Query] = [
    { source: "batch", destination: "api", port: 443, },
    { source: "web", destination: "api", port: 443, },
  ]
  let before = @moon_netpol.evaluate_many(data, queries)
  data.policies[2].selector["role"] = "other"
  data.policies[0].ingress.unwrap().clear()
  let after = @moon_netpol.evaluate_many(data, queries)
  assert_eq(before.map(d => d.allowed()), [false, true])
  assert_eq(after.map(d => d.allowed()), [true, false])
  assert_eq(before[1].ingress.selected[0].matched_rules, [0])
  assert_false(after[1].ingress.selected[0].has_rules())
  assert_true(before[0].egress.isolated())
  assert_false(after[0].egress.isolated())
}

///|
test "a batch reports the failing query instead of a partial decision list" {
  let data = example()
  let q : @moon_netpol.Query = { source: "web", destination: "api", port: 443, }
  let failure = (bad : @moon_netpol.Query) => {
    @test.expect_error(() => @moon_netpol.evaluate_many(data, [q, bad, q]))
  }
  assert_true(failure({ ..q, source: "", }) is Invalid("queries[1].source", _))
  assert_true(failure({ ..q, port: 0, }) is Invalid("queries[1].port", _))
  assert_true(
    failure({ ..q, destination: "missing", })
    is Incomplete("queries[1].destination", _),
  )
  assert_true(
    failure({ ..q, destination: "web", }) is Unsupported("queries[1]", _),
  )
  let partial = { ..data, complete: false, }
  assert_true(
    @test.expect_error(() => @moon_netpol.evaluate_many(partial, []))
    is Incomplete("snapshot", _),
  )
}
