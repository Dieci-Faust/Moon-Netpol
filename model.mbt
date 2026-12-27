///|
/// Each diagnostic carries the offending input location and a reason.
#derive(Debug)
pub(all) suberror Problem {
  Invalid(String, String)
  Unsupported(String, String)
  Incomplete(String, String)
}

///|
/// One namespace, with completeness explicitly attested by the caller.
pub(all) struct Snapshot {
  namespace_name : String
  complete : Bool
  pods : Array[Pod]
  policies : Array[Policy]
}

///|
pub(all) struct Pod {
  name : String
  labels : Map[String, String]?
  location : String
}

///|
/// None means the direction is absent from policyTypes.
/// Some([]) selects and isolates, but contributes no grants.
pub(all) struct Policy {
  name : String
  location : String
  selector : Map[String, String]
  ingress : Array[Rule]?
  egress : Array[Rule]?
}

///|
/// An empty list within a rule imposes no restriction.
pub(all) struct Rule {
  peers : Array[Map[String, String]]
  ports : Array[Port]
}

///|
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
/// One entry per selecting policy, including policies without a match.
pub struct Evidence {
  policy : String
  location : String
  matched_rules : Array[Int32]
}

///|
pub struct Side {
  selected : Array[Evidence]
}

///|
pub fn Side::isolated(self : Side) -> Bool {
  !self.selected.is_empty()
}

///|
pub fn Side::allowed(self : Side) -> Bool {
  !self.isolated() || self.selected.any(e => !e.matched_rules.is_empty())
}

///|
pub struct Decision {
  egress : Side
  ingress : Side
}

///|
pub fn Decision::allowed(self : Decision) -> Bool {
  self.egress.allowed() && self.ingress.allowed()
}
