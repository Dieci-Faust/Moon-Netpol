///|
/// Counts are weighted by the number of concrete TCP destination ports.
#derive(Eq, Debug)
pub struct PermissionCounts {
  before_allowed : Int64
  after_allowed : Int64
  gained : Int64
  lost : Int64
  unchanged : Int64
}

///|
#derive(Eq, Debug)
pub struct SideCounts {
  access : PermissionCounts
  isolation_changed : Int64
  evidence_changed : Int64
}

///|
/// Inclusive, starting at representative.query.port. Both complete
/// decisions are constant throughout this range for the given ordered pair.
#derive(Eq, Debug)
pub struct TcpComparisonRange {
  representative : ScopedComparison
  last_port : Int32
}

///|
/// All distinct directed Pod pairs in the first snapshot's order. Counts of
/// representatives and evidence units refer to work before adjacent merges.
#derive(Eq, Debug)
pub struct TcpComparison {
  pairs : Int64
  representatives : Int64
  evidence_units : Int64
  total : Int64
  access : PermissionCounts
  egress : SideCounts
  ingress : SideCounts
  evidence_only : Int64
  ranges : ReadOnlyArray[TcpComparisonRange]
}

///|
/// Only final permissions in this fixed population and TCP domain. Even if
/// true, directional restrictions, isolation or evidence may have changed.
pub fn TcpComparison::same_access(self : TcpComparison) -> Bool {
  self.access.unchanged == self.total
}

///|
fn PermissionCounts::empty() -> PermissionCounts {
  {
    before_allowed: 0L,
    after_allowed: 0L,
    gained: 0L,
    lost: 0L,
    unchanged: 0L,
  }
}

///|
fn PermissionCounts::add(
  self : PermissionCounts,
  before : Bool,
  after : Bool,
  n : Int64,
) -> PermissionCounts {
  {
    before_allowed: self.before_allowed + (if before { n } else { 0L }),
    after_allowed: self.after_allowed + (if after { n } else { 0L }),
    gained: self.gained + (if !before && after { n } else { 0L }),
    lost: self.lost + (if before && !after { n } else { 0L }),
    unchanged: self.unchanged + (if before == after { n } else { 0L }),
  }
}

///|
fn SideCounts::empty() -> SideCounts {
  {
    access: PermissionCounts::empty(),
    isolation_changed: 0L,
    evidence_changed: 0L,
  }
}

///|
fn SideCounts::add(
  self : SideCounts,
  before : Side,
  after : Side,
  change : SideChange,
  n : Int64,
) -> SideCounts {
  {
    access: self.access.add(before.allowed(), after.allowed(), n),
    isolation_changed: self.isolation_changed +
    (if change.isolation_changed { n } else { 0L }),
    evidence_changed: self.evidence_changed +
    (if change.evidence_changed { n } else { 0L }),
  }
}

///|
/// A full-domain product can overflow even Int64 for an Int32-sized array.
/// Bound the pair count before multiplying by any port count.
fn tcp_pair_count(n : Int32, segments : Int32) -> Int64 raise Problem {
  let pairs = n.to_int64() * (n.to_int64() - 1L)
  guard pairs <= 200000L && pairs * segments.to_int64() <= 200000L else {
    raise Unsupported("tcp.queries", "more than 200000 representative queries")
  }
  pairs
}

///|
const MAX_TCP_RANGES = 40000

///|
fn tcp_append_pair(
  ranges : Array[TcpComparisonRange],
  segments : Array[(Int32, Int32)],
  src : NamespacedName,
  dst : NamespacedName,
  before : (Int32) -> Decision,
  after : (Int32) -> Decision,
) -> Unit raise Problem {
  let start = ranges.length()
  for (lo, hi) in segments {
    let old = before(lo)
    let fresh = after(lo)
    if ranges.length() > start {
      let i = ranges.length() - 1
      let previous = ranges[i]
      if previous.last_port + 1 == lo &&
        previous.representative.before == old &&
        previous.representative.after == fresh {
        ranges[i] = { ..previous, last_port: hi, }
        continue
      }
    }
    guard ranges.length() < MAX_TCP_RANGES else {
      raise Unsupported("tcp.ranges", "more than 40000 evidence ranges")
    }
    let query = ScopedQuery::{ source: src, destination: dst, port: lo, }
    ranges.push({
      representative: compare_decisions(query, old, fresh),
      last_port: hi,
    })
  }
}

///|
/// Compare every TCP port 1..65535, excluding self traffic. Reject the whole
/// call above 200000 representatives, 400000 selected policy/rule entries
/// (both versions together), or 40000 merged output ranges.
pub fn compare_all_tcp(
  before : ClusterSnapshot,
  after : ClusterSnapshot,
) -> TcpComparison raise Problem {
  let (left, right) = comparison_batches(before, after)
  let pods = before.pods
  let n = pods.length()
  let segments = tcp_segments(before, after)
  let pairs = tcp_pair_count(n, segments.length())
  // Even when every port agrees, each pair needs its own replayable range.
  guard pairs <= MAX_TCP_RANGES.to_int64() else {
    raise Unsupported("tcp.ranges", "more than 40000 evidence ranges")
  }
  let count = segments.length().to_int64()
  let budget = TcpBudget::{
    uses_per_side: if n < 2 {
      0L
    } else {
      (n - 1).to_int64() * count
    },
    evidence: 0L,
  }
  let ranges : Array[TcpComparisonRange] = []
  if pairs > 0L {
    let old = tcp_endpoints(left, pods, budget)
    let fresh = tcp_endpoints(right, pods, budget)
    for i, src in pods {
      for j, dst in pods {
        if i != j {
          tcp_append_pair(
            ranges,
            segments,
            src.id,
            dst.id,
            tcp_pair(old[i], old[j]),
            tcp_pair(fresh[i], fresh[j]),
          )
        }
      }
    }
  }
  let mut total = 0L
  let mut access = PermissionCounts::empty()
  let mut egress = SideCounts::empty()
  let mut ingress = SideCounts::empty()
  let mut only = 0L
  for span in ranges {
    let row = span.representative
    let width = (span.last_port - row.query.port + 1).to_int64()
    total += width
    access = access.add(row.before.allowed(), row.after.allowed(), width)
    egress = egress.add(row.before.egress, row.after.egress, row.egress, width)
    ingress = ingress.add(
      row.before.ingress,
      row.after.ingress,
      row.ingress,
      width,
    )
    if row.evidence_only() {
      only += width
    }
  }
  guard total == pairs * 65535L else {
    raise Unsupported("tcp.coverage", "incomplete TCP comparison")
  }
  {
    pairs,
    representatives: pairs * count,
    evidence_units: budget.evidence,
    total,
    access,
    egress,
    ingress,
    evidence_only: only,
    ranges: ReadOnlyArray::from_array(ranges[:]),
  }
}
