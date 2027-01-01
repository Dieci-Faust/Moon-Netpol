///|
/// A transition in permission, from the first policy version to the second.
#derive(Eq, Debug)
pub(all) enum PermissionChange {
  Unchanged
  Gained
  Lost
}

///|
/// A direction can change even when the other direction still denies access.
#derive(Eq, Debug)
pub struct SideChange {
  access : PermissionChange
  isolation_changed : Bool
  evidence_changed : Bool
}

///|
/// One explicit query and its full, ordered evidence in both policy versions.
#derive(Eq, Debug)
pub struct ScopedComparison {
  query : ScopedQuery
  before : Decision
  after : Decision
  access : PermissionChange
  egress : SideChange
  ingress : SideChange
}

///|
/// Includes changes to policy order, document locations or rule miss reasons.
pub fn ScopedComparison::evidence_only(self : ScopedComparison) -> Bool {
  self.egress.access == Unchanged &&
  self.ingress.access == Unchanged &&
  !self.egress.isolation_changed &&
  !self.ingress.isolation_changed &&
  (self.egress.evidence_changed || self.ingress.evidence_changed)
}

///|
fn permission_change(before : Bool, after : Bool) -> PermissionChange {
  match (before, after) {
    (false, true) => Gained
    (true, false) => Lost
    _ => Unchanged
  }
}

///|
fn side_change(before : Side, after : Side) -> SideChange {
  {
    access: permission_change(before.allowed(), after.allowed()),
    isolation_changed: before.isolated() != after.isolated(),
    evidence_changed: before != after,
  }
}

///|
fn comparison_batch(
  snapshot : ClusterSnapshot,
  version : String,
) -> ScopedBatch raise Problem {
  ScopedBatch::new(snapshot) catch {
    Invalid(path, reason) => raise Invalid("\{version}.\{path}", reason)
    Unsupported(path, reason) => raise Unsupported("\{version}.\{path}", reason)
    Incomplete(path, reason) => raise Incomplete("\{version}.\{path}", reason)
  }
}

///|
/// Both indexes are fully validated. Use the original coordinates for
/// diagnostics, but only compare identities and normalized labels.
fn check_population(
  before : ClusterSnapshot,
  after : ClusterSnapshot,
  left : Map[String, NamespaceIndex],
  right : Map[String, NamespaceIndex],
) -> Unit raise Problem {
  for ns in before.namespaces {
    guard right.contains(ns.name) else {
      raise Unsupported(
        "before.\{ns.location}.name",
        "snapshot mismatch: removed Namespace '\{ns.name}'",
      )
    }
  }
  for ns in after.namespaces {
    guard left.get(ns.name) is Some(old) else {
      raise Unsupported(
        "after.\{ns.location}.name",
        "snapshot mismatch: added Namespace '\{ns.name}'",
      )
    }
    guard old.labels == right[ns.name].labels else {
      raise Unsupported(
        "after.\{ns.location}.labels",
        "snapshot mismatch: labels changed for Namespace '\{ns.name}'",
      )
    }
  }
  for pod in before.pods {
    guard right[pod.id.namespace_name].pods.contains(pod.id.name) else {
      raise Unsupported(
        "before.\{pod.location}.name",
        "snapshot mismatch: removed Pod '\{pod.id.qualified()}'",
      )
    }
  }
  for pod in after.pods {
    let { namespace_name, name, } = pod.id
    guard left[namespace_name].pods.get(name) is Some(old) else {
      raise Unsupported(
        "after.\{pod.location}.name",
        "snapshot mismatch: added Pod '\{pod.id.qualified()}'",
      )
    }
    guard old == right[namespace_name].pods[name] else {
      raise Unsupported(
        "after.\{pod.location}.labels",
        "snapshot mismatch: labels changed for Pod '\{pod.id.qualified()}'",
      )
    }
  }
}

///|
fn comparison_batches(
  before : ClusterSnapshot,
  after : ClusterSnapshot,
) -> (ScopedBatch, ScopedBatch) raise Problem {
  let left = comparison_batch(before, "before")
  let right = comparison_batch(after, "after")
  check_population(before, after, left.index, right.index)
  (left, right)
}

///|
fn compare_decisions(
  query : ScopedQuery,
  old : Decision,
  fresh : Decision,
) -> ScopedComparison {
  {
    query,
    before: old,
    after: fresh,
    access: permission_change(old.allowed(), fresh.allowed()),
    egress: side_change(old.egress, fresh.egress),
    ingress: side_change(old.ingress, fresh.ingress),
  }
}

///|
/// Compare only the supplied directed queries. Validate both populations
/// even for an empty batch. Any mismatch or query error fails the whole call.
pub fn compare_scoped_many(
  before : ClusterSnapshot,
  after : ClusterSnapshot,
  queries : ArrayView[ScopedQuery],
) -> ReadOnlyArray[ScopedComparison] raise Problem {
  let (left, right) = comparison_batches(before, after)
  ReadOnlyArray::makei(queries.length(), i => {
    let query = queries[i]
    let path = "queries[\{i}]"
    let old = left.decide(query, path)
    let fresh = right.decide(query, path)
    compare_decisions(query, old, fresh)
  })
}
