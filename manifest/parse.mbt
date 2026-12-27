///|
/// Read one namespace of plain Pods and networking.k8s.io/v1 NetworkPolicies.
/// Completeness is an explicit caller assertion. Evaluation rejects partial input.
pub fn parse(
  text : String,
  complete~ : Bool,
) -> @policy.Snapshot raise @policy.Problem {
  let pods = []
  let policies = []
  let mut ns = ""
  let seen = Map([])
  for i, doc in documents(text) {
    let path = "doc[\{i + 1}]"
    let obj = mapping(doc, path)
    let kind = string_field(obj, "kind", path)
    let version = string_field(obj, "apiVersion", path)
    let expected = match kind {
      "Pod" | "Namespace" => "v1"
      "NetworkPolicy" => "networking.k8s.io/v1"
      _ => raise @policy.Unsupported("\{path}.kind", "unmodeled kind '\{kind}'")
    }
    guard version == expected else {
      raise @policy.Unsupported(
        "\{path}.apiVersion",
        "expected \{expected} for \{kind}",
      )
    }
    check_fields(
      obj,
      ["apiVersion", "kind", "metadata", "spec", "status"],
      path,
    )
    let location = "\{path}.metadata"
    let meta = mapping(required(obj, "metadata", path), location)
    let name = string_field(meta, "name", location)
    guard @syntax.subdomain(name) else {
      raise @policy.Invalid("\{location}.name", "invalid resource name")
    }
    let (current, ns_path) = if kind == "Namespace" {
      (name, "\{location}.name")
    } else {
      guard meta.contains("namespace") else {
        raise @policy.Incomplete(
          "\{location}.namespace",
          "explicit namespace required",
        )
      }
      (string_field(meta, "namespace", location), "\{location}.namespace")
    }
    guard @syntax.namespace_name(current) else {
      raise @policy.Invalid(ns_path, "invalid namespace name")
    }
    if !ns.is_empty() && ns != current {
      raise @policy.Unsupported(
        ns_path,
        "multiple namespaces: '\{ns}' and '\{current}'",
      )
    }
    ns = current
    // The structured Policy stores its spec location, so report duplicate
    // metadata here while the original resource path is still available.
    let identity = (kind, name)
    if seen.get(identity) is Some(first) {
      raise @policy.Invalid(
        "\{location}.name",
        "duplicate \{kind} '\{name}', first seen at \{first}.name",
      )
    }
    seen[identity] = location
    if kind == "Pod" {
      if obj.get("spec") is Some(spec) {
        match mapping(spec, "\{path}.spec").get("hostNetwork") {
          None | Some(Boolean(false)) => ()
          Some(Boolean(true)) =>
            raise @policy.Unsupported(
              "\{path}.spec.hostNetwork",
              "host networking is CNI-specific",
            )
          _ =>
            raise @policy.Invalid(
              "\{path}.spec.hostNetwork",
              "expected a boolean",
            )
        }
      }
      let known = match meta.get("labels") {
        Some(node) => Some(labels(node, "\{location}.labels"))
        None => None
      }
      pods.push(@policy.Pod::{ name, labels: known, location, })
    } else if kind == "NetworkPolicy" {
      policies.push(policy(name, required(obj, "spec", path), "\{path}.spec"))
    }
  }
  if ns.is_empty() {
    raise @policy.Incomplete("snapshot", "no input objects")
  }
  { namespace_name: ns, complete, pods, policies, }
}
