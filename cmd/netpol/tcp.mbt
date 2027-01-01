///|
fn describe_counts(c : @policy.PermissionCounts, total : Int64) -> String {
  "before_allowed=\{c.before_allowed} before_denied=\{total-c.before_allowed} after_allowed=\{c.after_allowed} after_denied=\{total-c.after_allowed} gained=\{c.gained} lost=\{c.lost} unchanged=\{c.unchanged}"
}

///|
fn describe_side_counts(
  name : String,
  counts : @policy.SideCounts,
  total : Int64,
) -> String {
  "\{name} \{describe_counts(counts.access,total)} isolation_changed=\{counts.isolation_changed} evidence_changed=\{counts.evidence_changed}"
}

///|
priv enum TcpOutput {
  Full
  Summary
  Locate(@policy.ScopedQuery)
}

///|
/// compare_all_tcp already checked that both snapshots have the same
/// population. Use it even for an empty report (zero or one Pod).
fn check_location(
  snapshot : @policy.ClusterSnapshot,
  query : @policy.ScopedQuery,
) -> Unit raise @policy.Problem {
  guard query.port >= 1 && query.port <= 65535 else {
    raise @policy.Invalid("locate.port", "expected a port in 1..65535")
  }
  let endpoints = [
    (query.source, "locate.source"),
    (query.destination, "locate.destination"),
  ]
  // As with scoped queries, check both names before resolving either one.
  for (id, path) in endpoints {
    guard @syntax.namespace_name(id.namespace_name) else {
      raise @policy.Invalid("\{path}.namespace", "invalid namespace name")
    }
    guard @syntax.subdomain(id.name) else {
      raise @policy.Invalid("\{path}.name", "invalid resource name")
    }
  }
  for (id, path) in endpoints {
    guard snapshot.namespaces.any(ns => ns.name == id.namespace_name) else {
      raise @policy.Incomplete(
        "\{path}.namespace",
        "missing Namespace '\{id.namespace_name}'",
      )
    }
    guard snapshot.pods.any(pod => pod.id == id) else {
      raise @policy.Incomplete(path, "missing Pod '\{id.qualified()}'")
    }
  }
  guard query.source != query.destination else {
    raise @policy.Unsupported("locate", "self traffic is outside this model")
  }
}

///|
fn locate_range(
  ranges : ReadOnlyArray[@policy.TcpComparisonRange],
  query : @policy.ScopedQuery,
) -> @policy.TcpComparisonRange raise @policy.Problem {
  let mut found = None
  for span in ranges {
    let first = span.representative.query
    if first.source == query.source &&
      first.destination == query.destination &&
      first.port <= query.port &&
      query.port <= span.last_port {
      guard found is None else {
        raise @policy.Unsupported("tcp.coverage", "overlapping TCP ranges")
      }
      found = Some(span)
    }
  }
  guard found is Some(span) else {
    raise @policy.Unsupported("tcp.coverage", "missing TCP range")
  }
  span
}

///|
fn describe_range(span : @policy.TcpComparisonRange) -> String {
  let row = span.representative
  "ports=\{row.query.port}..\{span.last_port} | \{render_comparison(row)}"
}

///|
/// All formats consume the same fully validated report. Reserve two bytes
/// per emitted line for possible CRLF translation, including the last line.
fn render_tcp(
  report : @policy.TcpComparison,
  mode~ : TcpOutput = Full,
  limit~ : Int32 = 4194304,
) -> String raise @policy.Problem {
  let lines = []
  let mut remaining = limit
  fn line(text : String) -> Unit raise @policy.Problem {
    let room = remaining - 2
    let size = if text.length() > room {
      text.length()
    } else {
      @utf8.encode(text).length()
    }
    guard size <= room else {
      raise @policy.Unsupported(
        "tcp.output",
        "TCP comparison exceeds output byte limit (\{limit})",
      )
    }
    remaining = room - size
    lines.push(text)
  }
  let ranges = report.ranges.length()
  let suffix = match mode {
    Full => ""
    Summary => " mode=summary-only details=omitted omitted_ranges=\{ranges}"
    Locate(_) => " mode=locate details=selected omitted_ranges=\{ranges - 1}"
  }
  line(
    "TCP 1..65535 pairs=\{report.pairs} covered=\{report.total} representatives=\{report.representatives} evidence_units=\{report.evidence_units} ranges=\{ranges} same_access=\{report.same_access()} evidence_only=\{report.evidence_only}\{suffix}",
  )
  line("final \{describe_counts(report.access,report.total)}")
  line(describe_side_counts("egress", report.egress, report.total))
  line(describe_side_counts("ingress", report.ingress, report.total))
  match mode {
    Full =>
      for span in report.ranges {
        line(describe_range(span))
      }
    Summary => ()
    Locate(q) => {
      let span = locate_range(report.ranges, q)
      line(
        "selected=\{q.source.qualified()} -> \{q.destination.qualified()} TCP \{q.port}",
      )
      line(describe_range(span))
    }
  }
  lines.join("\n")
}
