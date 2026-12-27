///|
priv enum ExpectedRule {
  Hit
  WrongPeer
  WrongPort
  WrongBoth
}

///|
/// The four columns use TCP destination ports 1, 80, 443 and 65535 in that order.
/// Each evidence entry gives the selected policy ID and one row per rule.
/// An entry with zero rows still contributes isolation.
priv struct MatrixCase {
  name : String
  policies : Array[@moon_netpol.Policy]
  isolated : Bool
  permits : Array[Bool]
  evidence : Array[(String, Array[Array[ExpectedRule]])]
}

///|
fn matrix_cases(inbound : Bool) -> Array[MatrixCase] raise @moon_netpol.Problem {
  let subject = if inbound { "server" } else { "client" }
  let peer = if inbound { "client" } else { "server" }
  let first = @moon_netpol.Port::new(Tcp, Some(1))
  let http = @moon_netpol.Port::new(Tcp, Some(80))
  let https = @moon_netpol.Port::new(Tcp, Some(443))
  let last = @moon_netpol.Port::new(Tcp, Some(65535))
  let other = { "role": peer, "zone": "elsewhere" }
  let wanted = { "role": peer, "zone": "local" }
  fn policy(
    id : String,
    rules : Array[@moon_netpol.Rule],
  ) -> @moon_netpol.Policy {
    {
      name: subject + "-" + id,
      location: subject + "/" + id,
      selector: { "role": subject },
      ingress: if inbound {
        Some(rules)
      } else {
        None
      },
      egress: if inbound {
        None
      } else {
        Some(rules)
      },
    }
  }
  let wrong_target = policy("not-selected", [])
  let opposite = policy("other-direction", [])
  let wildcard : @moon_netpol.Rule = { peers: [], ports: [], }
  let all_ports = [true, true, true, true]
  [
    {
      name: "no-policy",
      policies: [],
      isolated: false,
      permits: all_ports,
      evidence: [],
    },
    {
      name: "wrong-subject-or-direction",
      policies: [
        { ..wrong_target, selector: { "role": subject, "zone": "elsewhere" }, },
        { ..opposite, ingress: opposite.egress, egress: opposite.ingress, },
      ],
      isolated: false,
      permits: all_ports,
      evidence: [],
    },
    {
      name: "empty-direction",
      policies: [policy("empty", [])],
      isolated: true,
      permits: [false, false, false, false],
      evidence: [("empty", [])],
    },
    {
      name: "empty-rule",
      policies: [policy("any", [wildcard])],
      isolated: true,
      permits: all_ports,
      evidence: [("any", [[Hit, Hit, Hit, Hit]])],
    },
    {
      // TCP 80 has the right port and peer in different rules.
      name: "split-rules",
      policies: [
        policy("split", [
          { peers: [other], ports: [http], },
          { peers: [wanted], ports: [https], },
        ]),
      ],
      isolated: true,
      permits: [false, false, true, false],
      evidence: [
        (
          "split",
          [
            [WrongBoth, WrongPeer, WrongBoth, WrongBoth],
            [WrongPort, WrongPort, Hit, WrongPort],
          ],
        ),
      ],
    },
    {
      // TCP 443 has the right port and peer in different policies.
      name: "split-policies",
      policies: [
        policy("foreign", [{ peers: [other], ports: [https], }]),
        policy("local", [{ peers: [wanted], ports: [http], }]),
      ],
      isolated: true,
      permits: [false, true, false, false],
      evidence: [
        ("foreign", [[WrongBoth, WrongBoth, WrongPeer, WrongBoth]]),
        ("local", [[WrongPort, Hit, WrongPort, WrongPort]]),
      ],
    },
    {
      name: "boundary-ports",
      policies: [
        policy("edges", [
          { peers: [other, wanted], ports: [first, last], },
          { peers: [], ports: [first], },
        ]),
      ],
      isolated: true,
      permits: [true, false, false, true],
      evidence: [
        (
          "edges",
          [
            [Hit, WrongPort, WrongPort, Hit],
            [Hit, WrongPort, WrongPort, WrongPort],
          ],
        ),
      ],
    },
    {
      name: "additive-grants",
      policies: [
        policy("web", [{ peers: [wanted], ports: [http, https], }]),
        policy("empty", []),
        policy("tls", [
          { peers: [other], ports: [], },
          { peers: [wanted], ports: [https], },
          { peers: [], ports: [https], },
        ]),
      ],
      isolated: true,
      permits: [false, true, true, false],
      evidence: [
        ("web", [[WrongPort, Hit, Hit, WrongPort]]),
        ("empty", []),
        (
          "tls",
          [
            [WrongPeer, WrongPeer, WrongPeer, WrongPeer],
            [WrongPort, WrongPort, Hit, WrongPort],
            [WrongPort, WrongPort, Hit, WrongPort],
          ],
        ),
      ],
    },
  ]
}

///|
fn check_matrix_side(
  side : @moon_netpol.Side,
  scenario : MatrixCase,
  subject : String,
  column : Int32,
  msg : String,
) -> Unit raise {
  assert_eq(side.isolated(), scenario.isolated, msg~)
  assert_eq(side.allowed(), scenario.permits[column], msg~)
  assert_eq(side.selected.length(), scenario.evidence.length(), msg~)
  for (id, rows) in scenario.evidence {
    let name = subject + "-" + id
    guard side.selected.iter().find_first(e => e.policy == name) is Some(entry) else {
      fail("\{msg}: missing policy \{name}")
    }
    let hits = []
    let misses : Array[@moon_netpol.RuleMiss] = []
    for i, row in rows {
      match row[column] {
        Hit => hits.push(i)
        WrongPeer => misses.push(PeerMismatch(i))
        WrongPort => misses.push(PortMismatch(i))
        WrongBoth => misses.push(PeerAndPortMismatch(i))
      }
    }
    assert_eq(entry.location, subject + "/" + id, msg~)
    assert_eq(entry.has_rules(), !rows.is_empty(), msg~)
    assert_eq(entry.matched_rules.iter().to_array(), hits, msg~)
    assert_eq(entry.missed_rules.iter().to_array(), misses, msg~)
  }
}

///|
test "512 directed cases check hand-written verdicts, evidence and batch parity" {
  let queries : Array[@moon_netpol.Query] = [1, 80, 443, 65535].map(port => {
    source: "client",
    destination: "server",
    port,
  })
  let pods : Array[@moon_netpol.Pod] = ["client", "server"].map(name => {
    name,
    labels: Some({ "role": name, "zone": "local" }),
    location: name,
  })
  let egress_cases = matrix_cases(false)
  let ingress_cases = matrix_cases(true)
  let mut count = 0
  for out in egress_cases {
    for incoming in ingress_cases {
      let combined = out.policies + incoming.policies
      for reversed in [false, true] {
        let snapshot : @moon_netpol.Snapshot = {
          namespace_name: "matrix",
          complete: true,
          pods,
          policies: if reversed {
            combined.rev()
          } else {
            combined
          },
        }
        let batch = @moon_netpol.evaluate_many(snapshot, queries)
        assert_eq(batch.length(), queries.length())
        for i, query in queries {
          let msg = "out=\{out.name} in=\{incoming.name} port=\{query.port} reversed=\{reversed}"
          let single = @moon_netpol.evaluate(
            snapshot,
            query.source,
            query.destination,
            query.port,
          )
          check_matrix_side(single.egress, out, "client", i, msg)
          check_matrix_side(single.ingress, incoming, "server", i, msg)
          assert_eq(
            single.allowed(),
            out.permits[i] && incoming.permits[i],
            msg~,
          )
          assert_eq(batch[i], single, msg~)
          count += 1
        }
      }
    }
  }
  assert_eq(count, 512)
}
