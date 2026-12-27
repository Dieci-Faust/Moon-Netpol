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
fn Rule::allows(self : Rule, peer : Map[String, String], port : Int32) -> Bool {
  (self.peers.is_empty() || self.peers.any(s => matches(s, peer))) &&
  (
    self.ports.is_empty() ||
    self.ports.any(p => p.protocol.contains(Tcp) && p.range.contains_port(port))
  )
}

///|
priv enum Direction {
  Egress
  Ingress
}

///|
fn side(
  policies : Array[Policy],
  direction : Direction,
  subject : Map[String, String],
  peer : Map[String, String],
  port : Int32,
) -> Side {
  let selected = []
  for policy in policies {
    let rules = match direction {
      Egress => policy.egress
      Ingress => policy.ingress
    }
    if rules is Some(rules) && matches(policy.selector, subject) {
      let matched_rules = []
      for i, rule in rules {
        if rule.allows(peer, port) {
          matched_rules.push(i)
        }
      }
      selected.push({
        policy: policy.name,
        location: policy.location,
        matched_rules,
      })
    }
  }
  { selected, }
}

///|
fn endpoint(
  pods : Map[String, Pod],
  name : String,
) -> Map[String, String] raise Problem {
  guard pods.get(name) is Some(pod) else {
    raise Incomplete("query", "missing Pod '\{name}'")
  }
  guard pod.labels is Some(labels) else {
    raise Incomplete(
      "\{pod.location}.labels",
      "unknown labels for Pod '\{name}'",
    )
  }
  labels
}

///|
/// Analyze initiation of a direct TCP connection between distinct ordinary Pods.
pub fn evaluate(
  snapshot : Snapshot,
  source : String,
  destination : String,
  port : Int32,
) -> Decision raise Problem {
  guard port >= 1 && port <= 65535 else {
    raise Invalid("query.port", "expected a port in 1..65535")
  }
  guard snapshot.complete && !snapshot.namespace_name.is_empty() else {
    raise Incomplete(
      "snapshot", "a complete, single-namespace snapshot is required",
    )
  }
  let pods = Map([])
  for pod in snapshot.pods {
    if pod.name.is_empty() || pods.contains(pod.name) {
      raise Invalid(pod.location, "empty or duplicate Pod name '\{pod.name}'")
    }
    pods[pod.name] = pod
  }
  let names = Map([])
  for policy in snapshot.policies {
    if policy.name.is_empty() || names.contains(policy.name) {
      raise Invalid(
        policy.location,
        "empty or duplicate policy name '\{policy.name}'",
      )
    }
    names[policy.name] = true
    if policy.ingress is None && policy.egress is None {
      raise Unsupported(policy.location, "explicit policyTypes required")
    }
  }
  let src = endpoint(pods, source)
  let dst = endpoint(pods, destination)
  guard source != destination else {
    raise Unsupported("query", "self traffic is outside this model")
  }
  {
    egress: side(snapshot.policies, Egress, src, dst, port),
    ingress: side(snapshot.policies, Ingress, dst, src, port),
  }
}
