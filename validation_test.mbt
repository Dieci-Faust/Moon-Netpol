///|
test "invalid endpoint syntax differs from a missing Pod" {
  let data = example()
  for bad in ["", "web ", "web..app", "-web", "api.", "Web"] {
    assert_true(
      @test.expect_error(() => @moon_netpol.evaluate(data, bad, "api", 443))
      is Invalid("query.source", _),
    )
    assert_true(
      @test.expect_error(() => @moon_netpol.evaluate(data, "web", bad, 443))
      is Invalid("query.destination", _),
    )
  }
  assert_true(
    @test.expect_error(() => @moon_netpol.evaluate(data, "web", "db.prod", 443))
    is Incomplete("query.destination", _),
  )
}

///|
test "a bad isolation selector cannot accidentally release batch" {
  let data = example()
  data.policies[2] = { ..data.policies[2], selector: { "role": "batch " }, }
  let err = @test.expect_error(() => {
    @moon_netpol.evaluate(data, "batch", "api", 443)
  })
  assert_true(err is Invalid("source-deny.podSelector.matchLabels.role", _))
}

///|
test "validate the whole structured snapshot including unselected policies" {
  let data = example()
  let invalid = (s : @moon_netpol.Snapshot) => {
    @test.expect_error(() => @moon_netpol.evaluate(s, "web", "api", 443))
  }
  assert_true(
    invalid({ ..data, namespace_name: "demo.bad", })
    is Invalid("snapshot.namespace", _),
  )
  assert_true(
    invalid({ ..data, namespace_name: "", }) is Invalid("snapshot.namespace", _),
  )
  let pod = data.pods[1]
  data.pods[1] = { ..pod, name: "bad_name", }
  assert_true(invalid(data) is Invalid("batch.name", _))
  data.pods[1] = { ..pod, labels: Some({ "bad..dns/role": "x" }), }
  assert_true(invalid(data) is Invalid("batch.labels.bad..dns/role", _))
  data.pods[1] = pod
  let policy = data.policies[2]
  data.policies[2] = { ..policy, name: "bad policy", }
  assert_true(invalid(data) is Invalid("source-deny.name", _))
  data.policies[2] = {
    ..policy,
    egress: Some([{ peers: [{ "tier": " bad" }], ports: [], }]),
  }
  assert_true(
    invalid(data)
    is Invalid("source-deny.egress[0].to[0].podSelector.matchLabels.tier", _),
  )
  data.policies[2] = {
    ..policy,
    ingress: Some([{ peers: [{ "bad/key/name": "x" }], ports: [], }]),
  }
  assert_true(
    invalid(data)
    is Invalid(
      "source-deny.ingress[0].from[0].podSelector.matchLabels.bad/key/name",
      _,
    ),
  )
}

///|
test "empty values and qualified names retain exact equality" {
  let data = example()
  data.pods[0] = {
    ..data.pods[0],
    labels: Some({ "app.example.org/Team_1": "" }),
  }
  data.policies[0] = {
    ..data.policies[0],
    ingress: Some([{ peers: [{ "app.example.org/Team_1": "" }], ports: [], }]),
  }
  assert_true(@moon_netpol.evaluate(data, "web", "api", 443).allowed())
  data.pods[0] = { ..data.pods[0], labels: Some({}), }
  assert_false(@moon_netpol.evaluate(data, "web", "api", 443).allowed())
}
