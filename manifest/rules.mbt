///|
fn labels(
  node : @yaml.Yaml,
  path : String,
) -> Map[String, String] raise @policy.Problem {
  let result = Map([])
  for key, value in mapping(node, path) {
    guard @syntax.label_key(key) else {
      raise @policy.Invalid("\{path}.\{key}", "invalid label key")
    }
    guard value is String(text) && @syntax.label_value(text) else {
      raise @policy.Invalid(
        "\{path}.\{key}",
        "invalid label value, expected a Kubernetes label string",
      )
    }
    result[key] = text
  }
  result
}

///|
fn selector(
  node : @yaml.Yaml,
  path : String,
) -> Map[String, String] raise @policy.Problem {
  let fields = mapping(node, path)
  if fields.contains("matchExpressions") {
    raise @policy.Unsupported(
      "\{path}.matchExpressions",
      "only matchLabels is modeled",
    )
  }
  check_fields(fields, ["matchLabels"], path)
  match fields.get("matchLabels") {
    None => Map([])
    Some(value) => labels(value, "\{path}.matchLabels")
  }
}

///|
fn peer(
  node : @yaml.Yaml,
  path : String,
) -> Map[String, String] raise @policy.Problem {
  let fields = mapping(node, path)
  for key in ["namespaceSelector", "ipBlock"] {
    if fields.contains(key) {
      raise @policy.Unsupported(
        "\{path}.\{key}",
        "only same-namespace podSelector is modeled",
      )
    }
  }
  check_fields(fields, ["podSelector"], path)
  selector(required(fields, "podSelector", path), "\{path}.podSelector")
}

///|
fn named_port(name : String) -> Bool {
  name.length() <= 15 &&
  name.iter().any(c => c.is_ascii_lowercase()) &&
  name.iter().all(c => c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') &&
  !name.has_prefix("-") &&
  !name.has_suffix("-") &&
  !name.contains("--")
}

///|
fn port(node : @yaml.Yaml, path : String) -> @policy.Port raise @policy.Problem {
  let fields = mapping(node, path)
  if fields.contains("endPort") {
    raise @policy.Unsupported("\{path}.endPort", "port ranges are not modeled")
  }
  check_fields(fields, ["protocol", "port"], path)
  match fields.get("protocol") {
    None | Some(String("TCP")) => ()
    Some(String("UDP" | "SCTP")) =>
      raise @policy.Unsupported("\{path}.protocol", "only TCP is modeled")
    _ =>
      raise @policy.Invalid(
        "\{path}.protocol",
        "invalid NetworkPolicy protocol",
      )
  }
  let location = "\{path}.port"
  let number = match fields.get("port") {
    None => None
    Some(Integer(n)) if n >= 1L && n <= 65535L => Some(n.to_int())
    Some(String(name)) if named_port(name) =>
      raise @policy.Unsupported(
        location,
        "named port '\{name}' cannot be resolved",
      )
    _ =>
      raise @policy.Invalid(
        location, "expected a TCP number in 1..65535 or a valid port name",
      )
  }
  @policy.Port::new(Tcp, number, location~)
}

///|
fn rule(
  node : @yaml.Yaml,
  path : String,
  key : String,
) -> @policy.Rule raise @policy.Problem {
  let fields = mapping(node, path)
  check_fields(fields, [key, "ports"], path)
  let peers = items(fields.get(key), "\{path}.\{key}").mapi((i, value) => {
    peer(value, "\{path}.\{key}[\{i}]")
  })
  let ports = items(fields.get("ports"), "\{path}.ports").mapi((i, value) => {
    port(value, "\{path}.ports[\{i}]")
  })
  { peers, ports, }
}

///|
fn policy(
  name : String,
  node : @yaml.Yaml,
  path : String,
) -> @policy.Policy raise @policy.Problem {
  let spec = mapping(node, path)
  check_fields(spec, ["podSelector", "policyTypes", "ingress", "egress"], path)
  let types = items(spec.get("policyTypes"), "\{path}.policyTypes")
  if types.is_empty() {
    raise @policy.Unsupported(
      "\{path}.policyTypes",
      "explicit policyTypes required",
    )
  }
  // The v1.34 API validates count and membership. Repetition adds no direction.
  if types.length() > 2 {
    raise @policy.Invalid("\{path}.policyTypes", "expected at most two entries")
  }
  let mut inbound = false
  let mut outbound = false
  for i, item in types {
    match item {
      String("Ingress") => inbound = true
      String("Egress") => outbound = true
      _ =>
        raise @policy.Invalid("\{path}.policyTypes[\{i}]", "invalid direction")
    }
  }
  fn direction(
    enabled : Bool,
    key : String,
    peer_key : String,
  ) -> Array[@policy.Rule]? raise @policy.Problem {
    let loc = "\{path}.\{key}"
    let rules = items(spec.get(key), loc)
    if enabled {
      Some(rules.mapi((i, node) => rule(node, "\{loc}[\{i}]", peer_key)))
    } else if !rules.is_empty() {
      raise @policy.Unsupported(loc, "rules outside explicit policyTypes")
    } else {
      None
    }
  }
  // networking.k8s.io/v1 defaults an omitted spec.podSelector to {}.
  let target = match spec.get("podSelector") {
    Some(value) => selector(value, "\{path}.podSelector")
    None => Map([])
  }
  {
    name,
    location: path,
    selector: target,
    ingress: direction(inbound, "ingress", "from"),
    egress: direction(outbound, "egress", "to"),
  }
}
