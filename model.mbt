///|
/// Each case carries (input location, reason). Invalid means malformed input,
/// Unsupported means unmodeled semantics, and Incomplete means missing facts.
/// None of these is a policy verdict.
#derive(Debug)
pub(all) suberror Problem {
  Invalid(String, String)
  Unsupported(String, String)
  Incomplete(String, String)
}

///|
/// One namespace. Set complete only when all relevant Pods and every policy
/// in that namespace have been supplied. Evaluation checks this before queries.
pub(all) struct Snapshot {
  namespace_name : String
  complete : Bool
  pods : Array[Pod]
  policies : Array[Policy]
}

///|
/// None means labels are unknown. Some(Map([])) means a known empty set.
/// The manifest parser uses the metadata path as location.
pub(all) struct Pod {
  name : String
  labels : Map[String, String]?
  location : String
}

///|
/// None means the direction is absent from policyTypes.
/// Some([]) selects and isolates, but contributes no grants.
/// Location identifies the policy spec. An empty selector matches every Pod.
pub(all) struct Policy {
  name : String
  location : String
  selector : Map[String, String]
  ingress : Array[Rule]?
  egress : Array[Rule]?
}

///|
/// Both the peer and port conditions must match this rule. Alternatives
/// within a list are combined by OR. An empty list imposes no restriction.
pub(all) struct Rule {
  peers : Array[Map[String, String]]
  ports : Array[Port]
}

///|
/// A validated TCP constraint. Construct with Port::new(Tcp, Some(443))
/// or Port::new(Tcp, None). Type inference resolves Tcp from Moon-Fwcheck.
pub struct Port {
  protocol : @fw.Protocol
  range : @fw.PortRange
}

///|
/// Only TCP. None is an omitted port number, matching all TCP ports.
pub fn Port::new(
  protocol : @fw.Protocol,
  number : Int32?,
  location~ : String = "port",
) -> Port raise Problem {
  guard protocol == Tcp else {
    raise Unsupported(location, "only TCP is modeled")
  }
  let range = match number {
    None => @fw.PortRange::any()
    Some(n) => {
      guard n >= 1 && @fw.PortRange::single(n) is Some(port) else {
        raise Invalid(location, "expected a port in 1..65535")
      }
      port
    }
  }
  { protocol, range, }
}

///|
/// A TCP connection attempt within the snapshot's namespace.
pub(all) struct Query {
  source : String
  destination : String
  port : Int32
}

///|
/// A failed condition and the zero-based index of its rule.
#derive(Eq, Debug)
pub(all) enum RuleMiss {
  PeerMismatch(Int32)
  PortMismatch(Int32)
  PeerAndPortMismatch(Int32)
}

///|
/// One entry per selecting policy. Each rule index (zero-based) occurs exactly
/// once, in matched_rules or missed_rules. An empty direction has neither.
#derive(Eq, Debug)
pub struct Evidence {
  policy : String
  location : String
  matched_rules : ReadOnlyArray[Int32]
  missed_rules : ReadOnlyArray[RuleMiss]
}

///|
/// True even if every rule missed.
pub fn Evidence::has_rules(self : Evidence) -> Bool {
  !self.matched_rules.is_empty() || !self.missed_rules.is_empty()
}

///|
/// All selecting policies for one direction in input order, including misses.
#derive(Eq, Debug)
pub struct Side {
  selected : ReadOnlyArray[Evidence]
}

///|
/// Any selecting policy isolates the subject in this direction.
pub fn Side::isolated(self : Side) -> Bool {
  !self.selected.is_empty()
}

///|
/// An isolated side requires at least one matching rule across all policies.
pub fn Side::allowed(self : Side) -> Bool {
  !self.isolated() || self.selected.any(e => !e.matched_rules.is_empty())
}

///|
/// Evidence for source egress and destination ingress, even when either denies.
#derive(Eq, Debug)
pub struct Decision {
  egress : Side
  ingress : Side
}

///|
/// Both directions must allow the connection attempt.
pub fn Decision::allowed(self : Decision) -> Bool {
  self.egress.allowed() && self.ingress.allowed()
}
