///|
test "independent policy and INPUT verdicts, including a missing interface" {
  let snapshot = demo_snapshot()
  let rows = compare(snapshot, queries, rules)
  assert_eq(rows.map(r => r.decision.allowed()), [true, false, false, true])
  assert_eq(rows.map(r => r.firewall), [
    "ACCEPT (ruleVerdict, line 3)", "DROP (defaultPolicy, line 2)", "ACCEPT (ruleVerdict, line 3)",
    "UNKNOWN (missingInputInterface, line 4)",
  ])
  assert_false(rows[1].decision.ingress.allowed())
  assert_true(rows[1].decision.egress.allowed())
  assert_false(rows[2].decision.egress.allowed())
  assert_eq(rows[2].decision.ingress.selected[1].matched_rules, [0])
  assert_false(rows[3].decision.egress.isolated())
  assert_false(rows[3].decision.ingress.isolated())
}

///|
test "four TCP tuples match the hand-written Pod address table in order" {
  // Independent of address() and decode(): an incorrect round trip can agree.
  let expected =
    #|[
    #|  {"src":"192.0.2.10","dst":"198.51.100.20","proto":"tcp","sport":49152,"dport":443},
    #|  {"src":"192.0.2.10","dst":"198.51.100.20","proto":"tcp","sport":49152,"dport":80},
    #|  {"src":"192.0.2.11","dst":"198.51.100.20","proto":"tcp","sport":49152,"dport":443},
    #|  {"src":"192.0.2.10","dst":"192.0.2.11","proto":"tcp","sport":49152,"dport":443}
    #|]
  assert_eq(@json.parse(packets(queries)), @json.parse(expected))
}

///|
test "reject two Pods sharing an IP even across queries or opposite roles" {
  fn collision(pod : String) -> String raise {
    if pod == "batch" {
      address("web")
    } else {
      address(pod)
    }
  }

  // Two sources, both roles in one row, then opposite roles in separate rows.
  let api_to_batch = @netpol.Query::{
    source: "api",
    destination: "batch",
    port: 443,
  }
  let across = [queries[0], api_to_batch]
  ignore(packets(across))
  for batch in [[queries[0], queries[2]], [queries[3]], across] {
    ignore(@test.expect_error(() => packets(batch, resolve=collision)))
  }
  // Distinct names can still map incorrectly without any collision.
  fn wrong(pod : String) -> String raise {
    if pod == "web" {
      "192.0.2.99"
    } else {
      address(pod)
    }
  }

  let response = @engine.trace_batch(
    rules,
    "ipv4",
    packets(queries, resolve=wrong),
  )
  ignore(@test.expect_error(() => decode(response, queries)))
}

///|
test "a bad batch never yields a partial report" {
  let snapshot = demo_snapshot()
  let incomplete = { ..snapshot, complete: false, }
  assert_true(
    @test.expect_error(() => compare(incomplete, queries, rules))
    is @netpol.Incomplete("snapshot", _),
  )
  let bad = { ..queries[0], port: 0, }
  assert_true(
    @test.expect_error(() => compare(snapshot, [queries[0], bad], rules))
    is @netpol.Invalid("queries[1].port", _),
  )
  ignore(@test.expect_error(() => address("unknown")))
  ignore(@test.expect_error(() => compare(snapshot, [], rules)))
  assert_eq(compare(snapshot, Array::make(64, queries[0]), rules).length(), 64)
  ignore(
    @test.expect_error(() => {
      compare(snapshot, Array::make(65, queries[0]), rules)
    }),
  )
}

///|
test "a fragment's implicit default is never reported as confirmed ACCEPT" {
  let rows = compare(
    demo_snapshot(),
    [queries[0]],
    "-A INPUT -p tcp --dport 80 -j DROP\n",
  )
  assert_true(rows[0].firewall.has_prefix("UNKNOWN (implicitDefaultAccept"))
  let incomplete = compare(
    demo_snapshot(),
    [queries[0]],
    "*filter\n:INPUT DROP [0:0]\n",
  )
  assert_eq(
    incomplete[0].firewall,
    "UNKNOWN (incompletePolicy: missingCommit, line 1)",
  )
}

///|
test "all missing interface reasons survive the trace" {
  // FORWARD can check both interfaces. The demo itself always starts at INPUT.
  let rules = "*filter\n:FORWARD DROP [0:0]\n-A FORWARD -i demo0 -o demo1 -j ACCEPT\nCOMMIT\n"
  let packet =
    #|{"src":"192.0.2.10","dst":"198.51.100.20","proto":"tcp","sport":49152,"dport":443,"chain":"FORWARD"}
  let response = @json.parse(@engine.trace_batch(rules, "ipv4", packet))
  guard response is { "traces": [trace], .. } else { fail("missing trace") }
  assert_eq(
    describe(trace),
    "UNKNOWN (missingInputInterface, missingOutputInterface, line 3)",
  )
}

///|
test "an explicit default ACCEPT and a matched REJECT remain distinguishable" {
  let input = "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 80 -j REJECT\nCOMMIT\n"
  let rows = compare(demo_snapshot(), [queries[0], queries[1]], input)
  assert_eq(rows[0].firewall, "ACCEPT (defaultPolicy, line 2)")
  assert_eq(rows[1].firewall, "REJECT (ruleVerdict, line 3)")
}

///|
test "trace order, duplicates, packet identity and response shape" {
  let ordered = [queries[1], queries[0], queries[1]]
  let batch = compare(demo_snapshot(), ordered, rules)
  assert_eq(batch[0].firewall, batch[2].firewall)
  assert_eq(batch[0].decision, batch[2].decision)
  let response = @engine.trace_batch(rules, "ipv4", packets(ordered))
  let rejected = @engine.trace_batch(rules, "ipv4", "[]")
  assert_true(@json.parse(rejected) is { "error": String(_), .. })
  ignore(@test.expect_error(() => decode(rejected, ordered)))
  ignore(@test.expect_error(() => decode(response, queries)))
  ignore(
    @test.expect_error(() => {
      decode(response, [queries[0], queries[1], queries[1]])
    }),
  )
  ignore(
    @test.expect_error(() => {
      decode("{\"error\":\"invalid input\",\"traces\":[]}", [])
    }),
  )
}

///|
test "labels, policy directions and trace outcomes follow reordered and repeated queries" {
  let expected = @fs.read_file_to_string("expected.txt")
  let snapshot = demo_snapshot()
  let original = compare(snapshot, queries, rules)
  assert_eq(original.map(row => row.render()).join("\n") + "\n", expected)
  let lines = expected.split("\n").map(line => line.to_owned()).collect()
  let order = [2, 0, 3, 1, 2]
  let batch = order.map(i => queries[i])
  let rows = compare(snapshot, batch, rules)
  assert_eq(rows.map(row => row.render()), order.map(i => lines[i]))
}

///|
test "reject traces for the same TCP tuple with different interface or table context" {
  let batch = [queries[3]]
  let original = packets(batch)
  for
    extra in [
      "\"inIface\":\"demo0\"", "\"inIface\":\"other\"", "\"outIface\":\"other\"",
      "\"tableIndex\":0",
    ] {
    let changed = original.replace_all(old="}", new=",\{extra}}")
    let report = @engine.trace_batch(rules, "ipv4", changed)
    assert_true(@json.parse(report) is { "traces": [_], .. })
    ignore(@test.expect_error(() => decode(report, batch)))
  }
}

///|
test "Playgrounds preview confirms the two explicit changes in INPUT only" {
  let before = "*filter\n:INPUT DROP [0:0]\nCOMMIT\n"
  let raw = @engine.preview(before, rules, packets(queries), "ipv4")
  assert_true(
    @json.parse(raw)
    is {
      "packets": [
        { "access": "gained", .. },
        { "access"? : None, .. },
        { "access": "gained", .. },
        {
          "access"? : None,
          "right": { "outcome": { "kind": "uncertainMatch", .. }, .. },
          ..
        },
      ],
      ..
    },
  )
}
