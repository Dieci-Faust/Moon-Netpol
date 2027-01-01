///|
fn describe(outcome : Outcome, field : String) -> String {
  match outcome {
    Matched => "MATCH"
    Outside => "MISS outside"
    OtherFamily => "MISS family"
    Excluded(index) => "MISS except[\{index}]"
    Missing => "INCOMPLETE \{field}"
    BadAddress => "INVALID \{field}"
    BadCidr => "INVALID cidr"
    BadException(index, error) => {
      let reason = match error {
        InvalidNetwork => "invalid-network"
        WrongFamily => "wrong-family"
        EqualParent => "equal-parent"
        NotContained => "not-contained"
      }
      "INVALID except[\{index}] \{reason}"
    }
  }
}

///|
fn show_peer(
  block : IpBlock,
  direction : Direction,
  seen : Observations,
) -> Unit {
  let (at, field) = match direction {
    Ingress => ("ingress.from", "source")
    Egress => ("egress.to", "destination")
  }
  let address = direction.peer(seen).unwrap_or("<missing>")
  let result = describe(evaluate(block, direction, seen), field)
  println("\{at} \{field}=\{address} cidr=\{block.cidr} \{result}")
}

///|
fn main {
  let v4 : IpBlock = {
    cidr: "192.0.2.0/29",
    except: ["192.0.2.2/31", "192.0.2.6/32"],
  }
  let v6 : IpBlock = {
    cidr: "2001:db8::/125",
    except: ["2001:db8::2/127", "2001:db8::6/128"],
  }
  let a : Observations = {
    ingress_source: Some("192.0.2.1"),
    egress_destination: Some("192.0.2.2"),
  }
  let b : Observations = {
    ingress_source: Some("2001:db8::6"),
    egress_destination: Some("2001:db8::7"),
  }
  for direction in [Ingress, Egress] {
    show_peer(v4, direction, a)
  }
  for direction in [Ingress, Egress] {
    show_peer(v6, direction, b)
  }
  let outside : Observations = {
    ingress_source: Some("192.0.2.8"),
    egress_destination: Some("192.0.2.1"),
  }
  show_peer(v4, Ingress, outside)
  show_peer(v6, Egress, outside)
  let unknown : Observations = {
    ingress_source: None,
    egress_destination: Some("2001:db8::1::2"),
  }
  show_peer({ cidr: "0.0.0.0/0", except: [], }, Ingress, unknown)
  show_peer({ cidr: "::/0", except: [], }, Egress, unknown)
  // The first exclusion matches, but the second is outside the parent.
  show_peer({ ..v4, except: ["192.0.2.2/31", "192.0.2.8/32"], }, Ingress, {
    ..a,
    ingress_source: Some("192.0.2.2"),
  })
}
