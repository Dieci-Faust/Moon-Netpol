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
    if value is Null {
      raise @policy.Unsupported(
        "\{path}.\{key}",
        "quote null-like label strings",
      )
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
fn requirement(
  node : @yaml.Yaml,
  path : String,
) -> @policy.Requirement raise @policy.Problem {
  let fields = mapping(node, path)
  check_fields(fields, ["key", "operator", "values"], path)
  let key = string_field(fields, "key", path)
  let op : @policy.Operator = match string_field(fields, "operator", path) {
    "In" => In
    "NotIn" => NotIn
    "Exists" => Exists
    "DoesNotExist" => DoesNotExist
    _ => raise @policy.Invalid("\{path}.operator", "invalid selector operator")
  }
  let values = items(fields.get("values"), "\{path}.values").mapi((i, value) => {
    guard value is String(text) else {
      raise @policy.Invalid("\{path}.values[\{i}]", "expected a label string")
    }
    text
  })
  { key, op, values, }
}

///|
/// Classify a bare field before rejecting unsupported features. Explicit
/// null still means absent, and nonempty extensions keep their old errors.
fn extension_present(
  fields : Map[String, @yaml.Yaml],
  key : String,
  path : String,
) -> Bool raise @policy.Problem {
  match optional_field(fields, key) {
    None => false
    Some(BadValue) =>
      raise @policy.Invalid("\{path}.\{key}", "missing field value")
    Some(_) => true
  }
}

///|
fn selector(
  node : @yaml.Yaml,
  path : String,
  legacy~ : Bool,
) -> @policy.LabelSelector raise @policy.Problem {
  let fields = mapping(node, path)
  if legacy && extension_present(fields, "matchExpressions", path) {
    raise @policy.Unsupported(
      "\{path}.matchExpressions",
      "only matchLabels is modeled",
    )
  }
  check_fields(fields, ["matchLabels", "matchExpressions"], path)
  let match_labels = match optional_field(fields, "matchLabels") {
    None => Map([])
    Some(value) => labels(value, "\{path}.matchLabels")
  }
  let expr_path = "\{path}.matchExpressions"
  let match_expressions = items(fields.get("matchExpressions"), expr_path).mapi((
      i,
      node,
    ) => requirement(node, "\{expr_path}[\{i}]"),
  )
  let result = @policy.LabelSelector::{ match_labels, match_expressions, }
  if !match_expressions.is_empty() {
    result.validate(location=path)
  }
  result
}

///|
fn peer(
  node : @yaml.Yaml,
  path : String,
  legacy~ : Bool,
) -> @policy.Peer raise @policy.Problem {
  let fields = mapping(node, path)
  let has_ns = extension_present(fields, "namespaceSelector", path)
  let has_ip = extension_present(fields, "ipBlock", path)
  let has_pod = optional_field(fields, "podSelector") is Some(_)
  if legacy && has_ns {
    raise @policy.Unsupported(
      "\{path}.namespaceSelector",
      "only same-namespace podSelector is modeled",
    )
  }
  if has_ip {
    if !legacy && (has_ns || has_pod) {
      raise @policy.Invalid(
        "\{path}.ipBlock",
        "ipBlock cannot be combined with a selector",
      )
    }
    raise @policy.Unsupported("\{path}.ipBlock", "ipBlock is not modeled")
  }
  check_fields(fields, ["podSelector", "namespaceSelector", "ipBlock"], path)
  if !has_ns && !has_pod {
    raise @policy.Invalid(
      if legacy {
        "\{path}.podSelector"
      } else {
        path
      },
      "expected a peer selector",
    )
  }
  fn optional(key : String) -> @policy.LabelSelector? raise @policy.Problem {
    match optional_field(fields, key) {
      None => None
      Some(value) => Some(selector(value, "\{path}.\{key}", legacy~))
    }
  }
  {
    namespace_selector: optional("namespaceSelector"),
    pod_selector: optional("podSelector"),
  }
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
  if extension_present(fields, "endPort", path) {
    raise @policy.Unsupported("\{path}.endPort", "port ranges are not modeled")
  }
  check_fields(fields, ["protocol", "port", "endPort"], path)
  match optional_field(fields, "protocol") {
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
  let number = match optional_field(fields, "port") {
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
  legacy~ : Bool,
) -> @policy.ScopedRule raise @policy.Problem {
  let fields = mapping(node, path)
  check_fields(fields, [key, "ports"], path)
  let peers = items(fields.get(key), "\{path}.\{key}").mapi((i, value) => {
    peer(value, "\{path}.\{key}[\{i}]", legacy~)
  })
  let ports = items(fields.get("ports"), "\{path}.ports").mapi((i, value) => {
    port(value, "\{path}.ports[\{i}]")
  })
  { peers, ports, }
}

///|
fn policy(
  id : @policy.NamespacedName,
  node : @yaml.Yaml,
  path : String,
  legacy~ : Bool,
) -> @policy.ScopedPolicy raise @policy.Problem {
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
  ) -> Array[@policy.ScopedRule]? raise @policy.Problem {
    let loc = "\{path}.\{key}"
    let rules = items(spec.get(key), loc)
    if enabled {
      Some(
        rules.mapi((i, node) => rule(node, "\{loc}[\{i}]", peer_key, legacy~)),
      )
    } else if !rules.is_empty() {
      raise @policy.Unsupported(loc, "rules outside explicit policyTypes")
    } else {
      None
    }
  }
  // networking.k8s.io/v1 defaults an omitted spec.podSelector to {}.
  let target = match optional_field(spec, "podSelector") {
    Some(value) => selector(value, "\{path}.podSelector", legacy~)
    None => @policy.LabelSelector::new()
  }
  {
    id,
    location: path,
    selector: target,
    ingress: direction(inbound, "ingress", "from"),
    egress: direction(outbound, "egress", "to"),
  }
}
