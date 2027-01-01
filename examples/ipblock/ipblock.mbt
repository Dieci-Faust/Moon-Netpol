///|
// The dependency also accepts bare addresses and masks nonzero host bits.
// Require explicit network CIDRs for both the parent and every exception.
fn network(text : String) -> @fw.IpRange? {
  guard text.contains("/") else { return None }
  if @fw.Ipv4Cidr::parse(text) is Some(cidr) {
    let range = cidr.to_range()
    guard range.start == cidr.addr.value else { return None }
    return Some(V4(range))
  }
  guard @fw.Ipv6Cidr::parse(text) is Some(cidr) else { return None }
  let range = cidr.to_range()
  guard range.start == cidr.addr else { return None }
  Some(V6(range))
}

///|
fn point(text : String) -> @fw.IpRange? {
  match @fw.IpAddr::parse(text) {
    Some(V4(ip)) =>
      @fw.Ipv4Range::new(ip.value, ip.value).map(r => @fw.IpRange::V4(r))
    Some(V6(ip)) => @fw.Ipv6Range::new(ip, ip).map(r => @fw.IpRange::V6(r))
    None => None
  }
}

///|
fn Direction::peer(self : Direction, seen : Observations) -> String? {
  match self {
    Ingress => seen.ingress_source
    Egress => seen.egress_destination
  }
}

///|
fn evaluate(
  block : IpBlock,
  direction : Direction,
  seen : Observations,
) -> Outcome {
  guard network(block.cidr) is Some(parent) else { return BadCidr }
  // Validate the entire block before a missing peer or a hit can short-circuit.
  let exceptions = []
  for index, text in block.except {
    guard network(text) is Some(child) else {
      return BadException(index, InvalidNetwork)
    }
    guard parent.same_family(child) else {
      return BadException(index, WrongFamily)
    }
    guard parent != child else { return BadException(index, EqualParent) }
    guard parent.contains(child) else {
      return BadException(index, NotContained)
    }
    exceptions.push(child)
  }
  guard direction.peer(seen) is Some(text) else { return Missing }
  guard point(text) is Some(ip) else { return BadAddress }
  guard parent.same_family(ip) else { return OtherFamily }
  guard parent.contains(ip) else { return Outside }
  for index, child in exceptions {
    if child.contains(ip) {
      return Excluded(index)
    }
  }
  Matched
}
