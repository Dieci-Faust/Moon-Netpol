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
/// Reserve two bytes per line for possible CRLF translation. No summary is
/// printed until every range has passed the output budget check.
fn render_tcp(
  report : @policy.TcpComparison,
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
  line(
    "TCP 1..65535 pairs=\{report.pairs} covered=\{report.total} representatives=\{report.representatives} evidence_units=\{report.evidence_units} ranges=\{report.ranges.length()} same_access=\{report.same_access()} evidence_only=\{report.evidence_only}",
  )
  line("final \{describe_counts(report.access,report.total)}")
  line(describe_side_counts("egress", report.egress, report.total))
  line(describe_side_counts("ingress", report.ingress, report.total))
  for span in report.ranges {
    let row = span.representative
    line(
      "ports=\{row.query.port}..\{span.last_port} | \{render_comparison(row)}",
    )
  }
  lines.join("\n")
}
