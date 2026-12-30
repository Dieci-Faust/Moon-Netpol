///|
fn matches(
  selector : Map[String, String],
  labels : Map[String, String],
) -> Bool {
  for key, value in selector {
    if !labels.contains_kv(key, value) {
      return false
    }
  }
  true
}

///|
priv enum Direction {
  Egress
  Ingress
}

///|
priv struct Selection {
  policy : Policy
  rules : Array[Rule]
}

///|
/// A selection depends on the subject and direction only. Never cache a rule
/// match here: the opposite endpoint and TCP port can vary between queries.
fn select_policies(
  policies : Array[Policy],
  direction : Direction,
  subject : Map[String, String],
) -> Array[Selection] {
  let selected = []
  for policy in policies {
    let rules = match direction {
      Egress => policy.egress
      Ingress => policy.ingress
    }
    if rules is Some(rules) && matches(policy.selector, subject) {
      selected.push({ policy, rules, })
    }
  }
  selected
}

///|
fn port_matches(ports : Array[Port], port : Int32) -> Bool {
  ports.is_empty() ||
  ports.any(p => p.protocol.contains(Tcp) && p.range.contains_port(port))
}

///|
/// Record every rule once, with the same evidence vocabulary in both APIs.
fn record_rule(
  hits : Array[Int32],
  misses : Array[RuleMiss],
  j : Int32,
  peer_ok : Bool,
  port_ok : Bool,
) -> Unit {
  match (peer_ok, port_ok) {
    (true, true) => hits.push(j)
    (true, false) => misses.push(RuleMiss::PortMismatch(j))
    (false, true) => misses.push(RuleMiss::PeerMismatch(j))
    (false, false) => misses.push(RuleMiss::PeerAndPortMismatch(j))
  }
}

///|
fn rule_evidence(
  policy : String,
  location : String,
  hits : Array[Int32],
  misses : Array[RuleMiss],
) -> Evidence {
  {
    policy,
    location,
    matched_rules: ReadOnlyArray::from_array(hits[:]),
    missed_rules: ReadOnlyArray::from_array(misses[:]),
  }
}

///|
fn side(
  selected : Array[Selection],
  peer : Map[String, String],
  port : Int32,
) -> Side {
  let evidence = ReadOnlyArray::makei(selected.length(), i => {
    let { policy, rules, } = selected[i]
    let hits = []
    let misses = []
    for j, rule in rules {
      let peer_ok = rule.peers.is_empty() ||
        rule.peers.any(s => matches(s, peer))
      record_rule(hits, misses, j, peer_ok, port_matches(rule.ports, port))
    }
    rule_evidence(policy.name, policy.location, hits, misses)
  })
  { selected: evidence, }
}

///|
fn endpoint(
  pods : Map[String, Pod],
  name : String,
  path : String,
  field : String,
) -> Map[String, String] raise Problem {
  guard pods.get(name) is Some(pod) else {
    raise Incomplete("\{path}.\{field}", "missing Pod '\{name}'")
  }
  guard pod.labels is Some(labels) else {
    raise Incomplete(
      "\{pod.location}.labels",
      "unknown labels for Pod '\{name}' at \{path}.\{field}",
    )
  }
  labels
}

///|
/// The index lives only for the duration of the call. No shared mutable state
/// or cached results survive a caller editing a snapshot between calls.
priv struct Batch {
  pods : Map[String, Pod]
  policies : Array[Policy]
  egress : Map[String, Array[Selection]]
  ingress : Map[String, Array[Selection]]
}

///|
fn Batch::new(snapshot : Snapshot) -> Batch raise Problem {
  {
    pods: snapshot.index(),
    policies: snapshot.policies,
    egress: Map([]),
    ingress: Map([]),
  }
}

///|
fn Batch::decide(
  self : Batch,
  query : Query,
  path : String,
) -> Decision raise Problem {
  query.validate(path)
  let { source, destination, port, } = query
  let src = endpoint(self.pods, source, path, "source")
  let dst = endpoint(self.pods, destination, path, "destination")
  guard source != destination else {
    raise Unsupported(path, "self traffic is outside this model")
  }
  let outgoing = self.egress.get_or_init(source, () => {
    select_policies(self.policies, Egress, src)
  })
  let incoming = self.ingress.get_or_init(destination, () => {
    select_policies(self.policies, Ingress, dst)
  })
  { egress: side(outgoing, dst, port), ingress: side(incoming, src, port), }
}

///|
/// Analyze initiation of a direct TCP connection between distinct ordinary Pods.
pub fn evaluate(
  snapshot : Snapshot,
  source : String,
  destination : String,
  port : Int32,
) -> Decision raise Problem {
  let query = Query::{ source, destination, port, }
  Batch::new(snapshot).decide(query, "query")
}

///|
/// Evaluate in input order. One invalid or indeterminate query fails the whole
/// batch. An empty batch still validates the supplied snapshot.
pub fn evaluate_many(
  snapshot : Snapshot,
  queries : ArrayView[Query],
) -> ReadOnlyArray[Decision] raise Problem {
  let batch = Batch::new(snapshot)
  ReadOnlyArray::makei(queries.length(), i => {
    batch.decide(queries[i], "queries[\{i}]")
  })
}
