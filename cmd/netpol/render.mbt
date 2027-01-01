///|
fn verdict(allowed : Bool) -> String {
  if allowed {
    "ALLOW"
  } else {
    "DENY"
  }
}

///|
fn describe(name : String, side : @policy.Side) -> String {
  let selected = side.selected
    .map(e => {
      let rules = e.matched_rules.map(i => i.to_string()).join(",")
      let detail = if !e.has_rules() {
        " no-rules"
      } else if e.missed_rules.is_empty() {
        ""
      } else {
        let missed = e.missed_rules
          .map(miss => {
            match miss {
              PeerMismatch(i) => "\{i}:peer"
              PortMismatch(i) => "\{i}:port"
              PeerAndPortMismatch(i) => "\{i}:peer+port"
            }
          })
          .join(",")
        " missed=[\{missed}]"
      }
      "\{e.policy}@\{e.location}.\{name} matched=[\{rules}]\{detail}"
    })
    .join(", ")
  "\{name} \{verdict(side.allowed())} isolated=\{side.isolated()} selected=[\{selected}]"
}

///|
fn describe_decision(result : @policy.Decision) -> String {
  let egress = describe("egress", result.egress)
  let ingress = describe("ingress", result.ingress)
  "\{verdict(result.allowed())} | \{egress} | \{ingress}"
}

///|
fn permission(change : @policy.PermissionChange) -> String {
  match change {
    Gained => "GAINED"
    Lost => "LOST"
    Unchanged => "UNCHANGED"
  }
}

///|
fn describe_change(side : @policy.SideChange) -> String {
  "\{permission(side.access)} isolation_changed=\{side.isolation_changed} evidence_changed=\{side.evidence_changed}"
}

///|
fn render_comparison(row : @policy.ScopedComparison) -> String {
  let q = row.query
  [
    "\{q.source.qualified()} -> \{q.destination.qualified()} TCP \{q.port}",
    "access=\{permission(row.access)}",
    "egress=\{describe_change(row.egress)}",
    "ingress=\{describe_change(row.ingress)}",
    "evidence_only=\{row.evidence_only()}",
    "before \{describe_decision(row.before)}",
    "after \{describe_decision(row.after)}",
  ].join(" | ")
}
