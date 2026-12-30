///|
fn check_labels(
  labels : Map[String, String],
  path : () -> String,
) -> Unit raise Problem {
  for key, value in labels {
    if !@syntax.label_key(key) {
      raise Invalid("\{path()}.\{key}", "invalid label key")
    }
    if !@syntax.label_value(value) {
      raise Invalid("\{path()}.\{key}", "invalid label value")
    }
  }
}

///|
fn check_peers(
  rules : Array[Rule]?,
  location : String,
  direction : String,
  key : String,
) -> Unit raise Problem {
  if rules is Some(rules) {
    for i, rule in rules {
      for j, peer in rule.peers {
        check_labels(peer, () => {
          "\{location}.\{direction}[\{i}].\{key}[\{j}].podSelector.matchLabels"
        })
      }
    }
  }
}

///|
/// A decoded policy keeps its spec path for rule evidence. The resource
/// name lives in its sibling metadata. Preserve opaque caller locations.
fn policy_metadata(location : String) -> String {
  lexmatch location {
    (re"^doc\[[1-9][0-9]*\]" as resource) + re"\.spec$" =>
      "\{resource}.metadata"
    _ => location
  }
}

///|
/// Snapshot::index only builds fresh maps that are discarded on error. Detect
/// duplicates by size to avoid hashing each name twice (contains + set).
fn[T] insert_unique(map : Map[String, T], key : String, value : T) -> Bool {
  let size = map.length()
  map[key] = value
  map.length() > size
}

///|
/// Structured callers may bypass YAML or edit an already parsed snapshot.
/// Validate even unselected policies: an invalid selector must not remove isolation.
fn Snapshot::index(self : Snapshot) -> Map[String, Pod] raise Problem {
  guard self.complete else {
    raise Incomplete(
      "snapshot", "a complete, single-namespace snapshot is required",
    )
  }
  guard @syntax.namespace_name(self.namespace_name) else {
    raise Invalid("snapshot.namespace", "invalid namespace name")
  }
  let pods = Map([], capacity=self.pods.length())
  for pod in self.pods {
    if !@syntax.subdomain(pod.name) || !insert_unique(pods, pod.name, pod) {
      raise Invalid(
        "\{pod.location}.name",
        "invalid or duplicate Pod name '\{pod.name}'",
      )
    }
    if pod.labels is Some(labels) {
      check_labels(labels, () => "\{pod.location}.labels")
    }
  }
  let names = Map([], capacity=self.policies.length())
  for policy in self.policies {
    if !@syntax.subdomain(policy.name) ||
      !insert_unique(names, policy.name, true) {
      raise Invalid(
        "\{policy_metadata(policy.location)}.name",
        "invalid or duplicate policy name '\{policy.name}'",
      )
    }
    if policy.ingress is None && policy.egress is None {
      raise Unsupported(policy.location, "explicit policyTypes required")
    }
    check_labels(policy.selector, () => {
      "\{policy.location}.podSelector.matchLabels"
    })
    check_peers(policy.ingress, policy.location, "ingress", "from")
    check_peers(policy.egress, policy.location, "egress", "to")
  }
  pods
}

///|
fn Query::validate(self : Query, path : String) -> Unit raise Problem {
  guard self.port >= 1 && self.port <= 65535 else {
    raise Invalid("\{path}.port", "expected a port in 1..65535")
  }
  guard @syntax.subdomain(self.source) else {
    raise Invalid("\{path}.source", "invalid source Pod name")
  }
  guard @syntax.subdomain(self.destination) else {
    raise Invalid("\{path}.destination", "invalid destination Pod name")
  }
}
