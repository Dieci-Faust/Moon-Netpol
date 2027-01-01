///|
/// All labels have already been validated. A missing key is a known fact,
/// unlike a missing label map. See apimachinery v0.34.0 Requirement.Matches.
fn LabelSelector::matches_labels(
  self : LabelSelector,
  labels : Map[String, String],
) -> Bool {
  matches(self.match_labels, labels) &&
  self.match_expressions.all(req => {
    match (req.op, labels.get(req.key)) {
      (In, Some(value)) => req.values.contains(value)
      (NotIn, Some(value)) => !req.values.contains(value)
      (Exists, Some(_)) | (NotIn | DoesNotExist, None) => true
      _ => false
    }
  })
}

///|
priv struct Endpoint {
  id : NamespacedName
  ns : NamespaceIndex
  labels : Map[String, String]
}

///|
fn Peer::matches_endpoint(
  self : Peer,
  subject_ns : String,
  other : Endpoint,
) -> Bool {
  let namespace_ok = match self.namespace_selector {
    None => subject_ns == other.id.namespace_name
    Some(s) => s.matches_labels(other.ns.labels)
  }
  namespace_ok &&
  (match self.pod_selector {
    None => true
    Some(s) => s.matches_labels(other.labels)
  })
}

///|
priv struct ScopedSelection {
  policy : String
  location : String
  rules : Array[ScopedRule]
}

///|
/// Only iterate over the subject namespace. The Map retains insertion order.
fn Endpoint::each_selection(
  self : Endpoint,
  direction : Direction,
  visit : (ScopedSelection) -> Unit raise?,
) -> Unit raise? {
  for _, policy in self.ns.policies {
    let rules = match direction {
      Ingress => policy.ingress
      Egress => policy.egress
    }
    if rules is Some(rules) && policy.selector.matches_labels(self.labels) {
      visit(ScopedSelection::{
        policy: policy.id.qualified(),
        location: policy.location,
        rules,
      })
    }
  }
}

///|
fn Endpoint::select(
  self : Endpoint,
  direction : Direction,
) -> Array[ScopedSelection] {
  let selected = []
  self.each_selection(direction, s => selected.push(s))
  selected
}

///|
fn matches_peer(
  rule : ScopedRule,
  subject : Endpoint,
  other : Endpoint,
) -> Bool {
  rule.peers.is_empty() ||
  rule.peers.any(peer => peer.matches_endpoint(subject.id.namespace_name, other))
}

///|
priv struct ScopedBatch {
  index : Map[String, NamespaceIndex]
  egress : Map[NamespacedName, Array[ScopedSelection]]
  ingress : Map[NamespacedName, Array[ScopedSelection]]
}

///|
fn ScopedBatch::new(snapshot : ClusterSnapshot) -> ScopedBatch raise Problem {
  { index: snapshot.index(), egress: {}, ingress: {}, }
}

///|
fn ScopedBatch::endpoint(
  self : ScopedBatch,
  id : NamespacedName,
  path : String,
) -> Endpoint raise Problem {
  let ns = lookup_namespace(self.index, id, path)
  guard ns.pods.get(id.name) is Some(labels) else {
    raise Incomplete(path, "missing Pod '\{id.qualified()}'")
  }
  { id, ns, labels, }
}

///|
fn ScopedBatch::side(
  self : ScopedBatch,
  direction : Direction,
  subject : Endpoint,
  other : Endpoint,
  port : Int32,
) -> Side {
  let cache = match direction {
    Ingress => self.ingress
    Egress => self.egress
  }
  let selected = cache.get_or_init(subject.id, () => subject.select(direction))
  let evidence = ReadOnlyArray::makei(selected.length(), i => {
    let { policy, location, rules, } = selected[i]
    let hits = []
    let misses = []
    for j, rule in rules {
      let peer_ok = matches_peer(rule, subject, other)
      record_rule(hits, misses, j, peer_ok, port_matches(rule.ports, port))
    }
    rule_evidence(policy, location, hits, misses)
  })
  { selected: evidence, }
}

///|
fn ScopedBatch::decide(
  self : ScopedBatch,
  query : ScopedQuery,
  path : String,
) -> Decision raise Problem {
  let { source, destination, port, } = query
  guard port >= 1 && port <= 65535 else {
    raise Invalid("\{path}.port", "expected a port in 1..65535")
  }
  // Like Query::validate, reject syntax errors before looking up either Pod.
  let src_path = "\{path}.source"
  let dst_path = "\{path}.destination"
  source.validate(src_path)
  destination.validate(dst_path)
  let src = self.endpoint(source, src_path)
  let dst = self.endpoint(destination, dst_path)
  guard source != destination else {
    raise Unsupported(path, "self traffic is outside this model")
  }
  self.decide_pair(src, dst, port)
}

///|
fn ScopedBatch::decide_pair(
  self : ScopedBatch,
  src : Endpoint,
  dst : Endpoint,
  port : Int32,
) -> Decision {
  {
    egress: self.side(Egress, src, dst, port),
    ingress: self.side(Ingress, dst, src, port),
  }
}

///|
/// Evidence.policy is qualified as namespace/name. Both sides are always evaluated.
pub fn evaluate_scoped(
  snapshot : ClusterSnapshot,
  query : ScopedQuery,
) -> Decision raise Problem {
  ScopedBatch::new(snapshot).decide(query, "query")
}

///|
/// Validate once, preserve input order and fail the entire batch on any error.
pub fn evaluate_scoped_many(
  snapshot : ClusterSnapshot,
  queries : ArrayView[ScopedQuery],
) -> ReadOnlyArray[Decision] raise Problem {
  let batch = ScopedBatch::new(snapshot)
  ReadOnlyArray::makei(queries.length(), i => {
    batch.decide(queries[i], "queries[\{i}]")
  })
}

///|
/// A directed matrix cell binds its query to both sides of the decision.
#derive(Eq, Debug)
pub struct MatrixCell {
  query : ScopedQuery
  decision : Decision
}

///|
fn matrix_cell_count(n : Int32) -> Int32 raise Problem {
  let count = n.to_int64() * (n - 1).to_int64()
  guard count <= 2147483647L else {
    raise Unsupported("matrix", "too many directed pairs for one array")
  }
  count.to_int()
}

///|
/// All ordered pairs of distinct Pods, in snapshot order (source first).
/// Memory grows with the number of cells and their evidence.
pub fn evaluate_matrix(
  snapshot : ClusterSnapshot,
  port : Int32,
) -> ReadOnlyArray[MatrixCell] raise Problem {
  let batch = ScopedBatch::new(snapshot)
  guard port >= 1 && port <= 65535 else {
    raise Invalid("matrix.port", "expected a port in 1..65535")
  }
  let n = snapshot.pods.length()
  let count = matrix_cell_count(n)
  // Resolve endpoints once. The validated index ensures that different
  // positions refer to distinct identities. n < 2 produces no cells.
  let endpoints = snapshot.pods.mapi((i, pod) => {
    batch.endpoint(pod.id, "pods[\{i}]")
  })
  ReadOnlyArray::makei(count, k => {
    let i = k / (n - 1)
    let j = k % (n - 1)
    let src = endpoints[i]
    let dst = endpoints[if j < i { j } else { j + 1 }]
    let query = ScopedQuery::{ source: src.id, destination: dst.id, port, }
    { query, decision: batch.decide_pair(src, dst, port), }
  })
}
