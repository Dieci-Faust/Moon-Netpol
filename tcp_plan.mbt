///|
/// Every explicit port is a singleton. No rule can distinguish two ports
/// within one of the remaining nonempty gaps.
fn tcp_segments(
  before : ClusterSnapshot,
  after : ClusterSnapshot,
) -> Array[(Int32, Int32)] {
  let exact : Map[Int32, Bool] = Map([])
  for snapshot in [before, after] {
    for policy in snapshot.policies {
      for direction in [policy.egress, policy.ingress] {
        if direction is Some(rules) {
          for rule in rules {
            for port in rule.ports {
              if !port.range.is_any() {
                exact[port.range.start] = true
              }
            }
          }
        }
      }
    }
  }
  let ports = exact.keys().to_array()
  ports.sort()
  let segments = []
  let mut next = 1
  for port in ports {
    if next < port {
      segments.push((next, port - 1))
    }
    segments.push((port, port))
    next = port + 1
  }
  if next <= 65535 {
    segments.push((next, 65535))
  }
  segments
}

///|
/// None means unrestricted. Build once per selecting policy and direction,
/// even when a rule names all 65535 ports.
fn tcp_ports(rule : ScopedRule) -> Map[Int32, Bool]? {
  if rule.ports.is_empty() || rule.ports.any(p => p.range.is_any()) {
    return None
  }
  let ports : Map[Int32, Bool] = Map([])
  for port in rule.ports {
    ports[port.range.start] = true
  }
  Some(ports)
}

///|
priv struct TcpPolicy {
  selection : ScopedSelection
  ports : Array[Map[Int32, Bool]?]
}

///|
priv struct TcpEndpoint {
  endpoint : Endpoint
  egress : Array[TcpPolicy]
  ingress : Array[TcpPolicy]
}

///|
/// A selected policy contributes one evidence entry and one hit or miss
/// per rule, for each other Pod and each segment. Charge before indexing it.
priv struct TcpBudget {
  uses_per_side : Int64
  mut evidence : Int64
}

///|
fn tcp_endpoints(
  batch : ScopedBatch,
  pods : Array[ScopedPod],
  budget : TcpBudget,
) -> Array[TcpEndpoint] raise Problem {
  let outgoing : Map[String, TcpPolicy] = Map([])
  let incoming : Map[String, TcpPolicy] = Map([])
  fn prepare(
    subject : Endpoint,
    direction : Direction,
    cache : Map[String, TcpPolicy],
  ) -> Array[TcpPolicy] raise Problem {
    let selected = []
    subject.each_selection(direction, s => {
      let units = (1L + s.rules.length().to_int64()) * budget.uses_per_side
      guard units <= 400000L - budget.evidence else {
        raise Unsupported(
          "tcp.evidence", "more than 400000 policy and rule entries",
        )
      }
      budget.evidence += units
      selected.push(
        cache.get_or_init(s.policy, () => {
          selection: s,
          ports: s.rules.map(tcp_ports),
        }),
      )
    })
    selected
  }
  pods.mapi((i, pod) => {
    let endpoint = batch.endpoint(pod.id, "pods[\{i}]")
    {
      endpoint,
      egress: prepare(endpoint, Egress, outgoing),
      ingress: prepare(endpoint, Ingress, incoming),
    }
  })
}

///|
/// The peer is constant across the entire port domain of this ordered pair.
priv struct TcpPolicyMatch {
  policy : TcpPolicy
  peers : Array[Bool]
}

///|
fn tcp_matches(
  selected : Array[TcpPolicy],
  subject : Endpoint,
  other : Endpoint,
) -> Array[TcpPolicyMatch] {
  selected.map(policy => {
    let peers = policy.selection.rules.map(rule => {
      matches_peer(rule, subject, other)
    })
    { policy, peers, }
  })
}

///|
fn tcp_side(selected : Array[TcpPolicyMatch], port : Int32) -> Side {
  let evidence = ReadOnlyArray::makei(selected.length(), i => {
    let { policy, peers, } = selected[i]
    let hits = []
    let misses = []
    for j, ports in policy.ports {
      let port_ok = match ports {
        None => true
        Some(set) => set.contains(port)
      }
      record_rule(hits, misses, j, peers[j], port_ok)
    }
    rule_evidence(
      policy.selection.policy,
      policy.selection.location,
      hits,
      misses,
    )
  })
  { selected: evidence, }
}

///|
fn tcp_pair(src : TcpEndpoint, dst : TcpEndpoint) -> (Int32) -> Decision {
  let outgoing = tcp_matches(src.egress, src.endpoint, dst.endpoint)
  let incoming = tcp_matches(dst.ingress, dst.endpoint, src.endpoint)
  port => {
    egress: tcp_side(outgoing, port),
    ingress: tcp_side(incoming, port),
  }
}
