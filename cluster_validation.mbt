///|
const NS_NAME = "kubernetes.io/metadata.name"

///|
priv struct NamespaceIndex {
  labels : Map[String, String]
  pods : Map[String, Map[String, String]]
  policies : Map[String, ScopedPolicy]
}

///|
fn known_labels(
  labels : Map[String, String]?,
  location : String,
) -> Map[String, String] raise Problem {
  guard labels is Some(known) else {
    raise Incomplete("\{location}.labels", "unknown labels")
  }
  check_labels(known, () => "\{location}.labels")
  known
}

///|
fn NamespacedName::validate(
  self : NamespacedName,
  path : String,
) -> Unit raise Problem {
  guard @syntax.namespace_name(self.namespace_name) else {
    raise Invalid("\{path}.namespace", "invalid namespace name")
  }
  guard @syntax.subdomain(self.name) else {
    raise Invalid("\{path}.name", "invalid resource name")
  }
}

///|
/// The caller checks identity syntax before resolving references.
fn lookup_namespace(
  index : Map[String, NamespaceIndex],
  id : NamespacedName,
  path : String,
) -> NamespaceIndex raise Problem {
  guard index.get(id.namespace_name) is Some(ns) else {
    raise Incomplete(
      "\{path}.namespace",
      "missing Namespace '\{id.namespace_name}'",
    )
  }
  ns
}

///|
/// Validate all requirements, including redundant and contradictory ones.
pub fn LabelSelector::validate(
  self : LabelSelector,
  location~ : String = "selector",
) -> Unit raise Problem {
  let path = location
  check_labels(self.match_labels, () => "\{path}.matchLabels")
  for i, item in self.match_expressions {
    let at = "\{path}.matchExpressions[\{i}]"
    guard @syntax.label_key(item.key) else {
      raise Invalid("\{at}.key", "invalid label key")
    }
    match item.op {
      In | NotIn =>
        if item.values.is_empty() {
          raise Invalid(
            "\{at}.values",
            "In and NotIn require at least one value",
          )
        }
      Exists | DoesNotExist =>
        if !item.values.is_empty() {
          raise Invalid("\{at}.values", "existence operators require no values")
        }
    }
    for j, value in item.values {
      guard @syntax.label_value(value) else {
        raise Invalid("\{at}.values[\{j}]", "invalid label value")
      }
    }
  }
}

///|
fn validate_scoped_rules(
  rules : Array[ScopedRule]?,
  path : String,
  direction : String,
  key : String,
) -> Unit raise Problem {
  if rules is Some(rules) {
    for i, rule in rules {
      for j, peer in rule.peers {
        let at = "\{path}.\{direction}[\{i}].\{key}[\{j}]"
        guard peer.namespace_selector is Some(_) || peer.pod_selector is Some(_) else {
          raise Invalid(at, "expected a namespaceSelector or podSelector")
        }
        if peer.namespace_selector is Some(s) {
          s.validate(location="\{at}.namespaceSelector")
        }
        if peer.pod_selector is Some(s) {
          s.validate(location="\{at}.podSelector")
        }
      }
    }
  }
}

///|
fn ClusterSnapshot::index(
  self : ClusterSnapshot,
) -> Map[String, NamespaceIndex] raise Problem {
  guard self.complete else {
    raise Incomplete(
      "snapshot", "declare all relevant Pods and every policy in each namespace",
    )
  }
  let index = Map([], capacity=self.namespaces.length())
  for ns in self.namespaces {
    let path = ns.location
    guard @syntax.namespace_name(ns.name) && !index.contains(ns.name) else {
      raise Invalid(
        "\{path}.name",
        "invalid or duplicate Namespace '\{ns.name}'",
      )
    }
    let labels = known_labels(ns.labels, path)
    let effective = match labels.get(NS_NAME) {
      Some(value) if value != ns.name =>
        raise Invalid(
          "\{path}.labels.\{NS_NAME}",
          "conflicting namespace name label",
        )
      Some(_) => labels
      None => {
        let copy = labels.copy()
        copy[NS_NAME] = ns.name
        copy
      }
    }
    index[ns.name] = NamespaceIndex::{
      labels: effective,
      pods: {},
      policies: {},
    }
  }
  for pod in self.pods {
    pod.id.validate(pod.location)
    let ns = lookup_namespace(index, pod.id, pod.location)
    if ns.pods.contains(pod.id.name) {
      raise Invalid(
        "\{pod.location}.name",
        "duplicate Pod '\{pod.id.qualified()}'",
      )
    }
    ns.pods[pod.id.name] = known_labels(pod.labels, pod.location)
  }
  for policy in self.policies {
    let path = policy.location
    let meta = policy_metadata(path)
    policy.id.validate(meta)
    let ns = lookup_namespace(index, policy.id, meta)
    if !insert_unique(ns.policies, policy.id.name, policy) {
      raise Invalid(
        "\{meta}.name",
        "duplicate NetworkPolicy '\{policy.id.qualified()}'",
      )
    }
    if policy.ingress is None && policy.egress is None {
      raise Unsupported("\{path}.policyTypes", "explicit policyTypes required")
    }
    policy.selector.validate(location="\{path}.podSelector")
    validate_scoped_rules(policy.ingress, path, "ingress", "from")
    validate_scoped_rules(policy.egress, path, "egress", "to")
  }
  guard !index.is_empty() else {
    raise Incomplete("snapshot", "no Namespace objects")
  }
  index
}

///|
/// Validate the whole snapshot, including unselected policies and unused Pods.
pub fn ClusterSnapshot::validate(self : ClusterSnapshot) -> Unit raise Problem {
  ignore(self.index())
}
