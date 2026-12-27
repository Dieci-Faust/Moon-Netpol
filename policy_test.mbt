///|
fn example() -> @moon_netpol.Snapshot raise @moon_netpol.Problem {
  let pods : Array[@moon_netpol.Pod] = ["web", "batch", "api"].map(name => {
    name,
    labels: Some({ "role": name }),
    location: name,
  })
  let https = @moon_netpol.Port::new(Tcp, Some(443))
  let policies : Array[@moon_netpol.Policy] = ["web", "batch"].map(name => {
    name: "allow-\{name}-to-api",
    location: "source-\{name}",
    selector: { "role": "api" },
    ingress: Some([{ peers: [{ "role": name }], ports: [https], }]),
    egress: None,
  })
  policies.push({
    name: "deny-batch-egress",
    location: "source-deny",
    selector: { "role": "batch" },
    ingress: None,
    egress: Some([]),
  })
  { namespace_name: "demo", complete: true, pods, policies, }
}

///|
test "web: selected policies and matching ingress rule are distinct" {
  let data = example()
  let ok = @moon_netpol.evaluate(data, "web", "api", 443)
  assert_true(ok.allowed())
  assert_false(ok.egress.isolated())
  assert_true(ok.ingress.isolated())
  assert_eq(ok.ingress.selected.length(), 2)
  assert_eq(ok.ingress.selected[0].policy, "allow-web-to-api")
  assert_eq(ok.ingress.selected[0].location, "source-web")
  assert_eq(ok.ingress.selected[0].matched_rules, [0])
  assert_eq(ok.ingress.selected[1].matched_rules, [])
  let http = @moon_netpol.evaluate(data, "web", "api", 80)
  assert_false(http.allowed())
  assert_true(http.egress.allowed())
  assert_false(http.ingress.allowed())
  assert_true(http.ingress.isolated())
}

///|
test "batch: destination grant cannot override source isolation" {
  let data = example()
  let denied = @moon_netpol.evaluate(data, "batch", "api", 443)
  assert_false(denied.allowed())
  assert_true(denied.ingress.allowed())
  assert_eq(denied.ingress.selected[1].matched_rules, [0])
  assert_false(denied.egress.allowed())
  assert_eq(denied.egress.selected[0].policy, "deny-batch-egress")
  ignore(data.policies.pop())
  let allowed = @moon_netpol.evaluate(data, "batch", "api", 443)
  assert_true(allowed.allowed())
  assert_false(allowed.egress.isolated())
}

///|
test "no first match: all applicable rules contribute, including egress to peer" {
  let data = example()
  let egress = data.policies[2]
  let rule : @moon_netpol.Rule = {
    peers: [{ "role": "other" }, { "role": "api" }],
    ports: [
      @moon_netpol.Port::new(Tcp, Some(80)),
      @moon_netpol.Port::new(Tcp, Some(443)),
    ],
  }
  data.policies.push({
    ..egress,
    name: "grant",
    egress: Some([rule, { peers: [], ports: [], }]),
  })
  let a = @moon_netpol.evaluate(data, "batch", "api", 443)
  assert_true(a.allowed())
  assert_eq(a.egress.selected[1].matched_rules, [0, 1])
  data.policies.rev_in_place()
  let b = @moon_netpol.evaluate(data, "batch", "api", 443)
  assert_true(b.allowed())
  assert_eq(b.egress.selected[0].matched_rules, [0, 1])
  let c = @moon_netpol.evaluate(data, "batch", "web", 443)
  assert_eq(c.egress.selected[0].matched_rules, [1])
}

///|
test "empty selector, all label requirements, known empty vs missing labels" {
  let data = example()
  data.pods[0] = { ..data.pods[0], labels: Some({}), }
  data.policies[0] = {
    ..data.policies[0],
    selector: {},
    ingress: Some([{ peers: [{ "role": "web", "team": "blue" }], ports: [], }]),
  }
  assert_false(@moon_netpol.evaluate(data, "web", "api", 443).allowed())
  data.pods[0] = { ..data.pods[0], labels: Some({ "role": "web" }), }
  assert_false(@moon_netpol.evaluate(data, "web", "api", 443).allowed())
  data.pods[0] = {
    ..data.pods[0],
    labels: Some({ "role": "web", "team": "blue" }),
  }
  assert_true(@moon_netpol.evaluate(data, "web", "api", 443).allowed())
  data.pods[0] = { ..data.pods[0], labels: None, }
  assert_true(
    @test.expect_error(() => @moon_netpol.evaluate(data, "web", "api", 443))
    is Incomplete(_, _),
  )
}

///|
test "incomplete, invalid and unsupported never yield a decision" {
  let data = example()
  assert_true(
    @test.expect_error(() => {
      @moon_netpol.evaluate({ ..data, complete: false, }, "web", "api", 443)
    })
    is Incomplete(_, _),
  )
  assert_true(
    @test.expect_error(() => @moon_netpol.evaluate(data, "missing", "api", 443))
    is Incomplete(_, _),
  )
  assert_true(
    @test.expect_error(() => @moon_netpol.evaluate(data, "web", "web", 443))
    is Unsupported(_, _),
  )
  assert_true(
    @test.expect_error(() => @moon_netpol.Port::new(Udp, Some(53)))
    is Unsupported(_, _),
  )
  for n in [0, -1, 65536] {
    assert_true(
      @test.expect_error(() => @moon_netpol.Port::new(Tcp, Some(n)))
      is Invalid(_, _),
    )
    assert_true(
      @test.expect_error(() => @moon_netpol.evaluate(data, "web", "api", n))
      is Invalid(_, _),
    )
  }
  for n in [1, 65535] {
    ignore(@moon_netpol.Port::new(Tcp, Some(n)))
    assert_true(@moon_netpol.evaluate(data, "web", "batch", n).allowed())
  }
  data.pods.push(data.pods[0])
  assert_true(
    @test.expect_error(() => @moon_netpol.evaluate(data, "web", "api", 443))
    is Invalid(_, _),
  )
}
