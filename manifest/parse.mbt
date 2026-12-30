///|
/// ObjectMeta and PodSpec can have unmodeled fields. Go's encoding/json
/// folds case (including long s and Kelvin sign) for struct keys, whereas
/// strict decoding checks the exact name. Do not reinterpret label map keys.
fn check_field_case(
  fields : Map[String, @yaml.Yaml],
  path : String,
  modeled : Array[String],
) -> Unit raise @policy.Problem {
  for key, _ in fields {
    if modeled.contains(key) {
      continue
    }
    let folded = key
      .replace_all(old="ſ", new="s")
      .replace_all(old="K", new="k")
      .to_lower()
    for name in modeled {
      if folded == name.to_lower() {
        raise @policy.Invalid(
          "\{path}.\{key}",
          "use exact field name '\{name}'",
        )
      }
    }
  }
}

///|
/// One decoder for both input profiles. Reject extensions in legacy mode
/// before projecting the result to the original public types.
fn decode(
  text : String,
  complete~ : Bool,
  legacy~ : Bool,
) -> (@policy.ClusterSnapshot, String) raise @policy.Problem {
  let namespaces = []
  let pods = []
  let policies = []
  let mut ns = ""
  let seen = Map([])
  for i, doc in documents(text) {
    // A bare empty document has no object, but still occupies its raw index.
    if doc is BadValue {
      continue
    }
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
    check_field_case(meta, location, ["name", "namespace", "labels"])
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
    if legacy && !ns.is_empty() && ns != current {
      raise @policy.Unsupported(
        ns_path,
        "multiple namespaces: '\{ns}' and '\{current}'",
      )
    }
    ns = current
    // The structured Policy stores its spec location, so report duplicate
    // metadata here while the original resource path is still available.
    let id = @policy.NamespacedName::{ namespace_name: current, name, }
    let identity = (kind, id)
    if seen.get(identity) is Some(first) {
      raise @policy.Invalid(
        "\{location}.name",
        "duplicate \{kind} '\{name}', first seen at \{first}.name",
      )
    }
    seen[identity] = location
    fn known_labels() -> Map[String, String]? raise @policy.Problem {
      match optional_field(meta, "labels") {
        Some(node) => Some(labels(node, "\{location}.labels"))
        None => None
      }
    }
    if kind == "Namespace" {
      if meta.contains("namespace") {
        raise @policy.Invalid(
          "\{location}.namespace",
          "Namespace is cluster-scoped",
        )
      }
      let labels = known_labels()
      if legacy {
        // The legacy projection drops Namespace metadata before validation.
        let key = "kubernetes.io/metadata.name"
        if labels is Some(values) &&
          values.get(key) is Some(value) &&
          value != name {
          raise @policy.Invalid(
            "\{location}.labels.\{key}",
            "conflicting namespace name label",
          )
        }
      } else {
        namespaces.push(@policy.Namespace::{ name, labels, location, })
      }
    } else if kind == "Pod" {
      if optional_field(obj, "spec") is Some(spec) {
        let pod_spec = mapping(spec, "\{path}.spec")
        check_field_case(pod_spec, "\{path}.spec", ["hostNetwork"])
        match optional_field(pod_spec, "hostNetwork") {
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
      pods.push(@policy.ScopedPod::{ id, labels: known_labels(), location, })
    } else if kind == "NetworkPolicy" {
      // Validate policy metadata even though only the spec selects Pods.
      ignore(known_labels())
      policies.push(
        policy(id, required(obj, "spec", path), "\{path}.spec", legacy~),
      )
    }
  }
  if ns.is_empty() {
    raise @policy.Incomplete("snapshot", "no input objects")
  }
  ({ namespaces, complete, pods, policies, }, ns)
}

///|
/// Preserve unknown label sets. Call validate or evaluate before using the snapshot.
pub fn parse_cluster(
  text : String,
  complete~ : Bool,
) -> @policy.ClusterSnapshot raise @policy.Problem {
  let (snapshot, _) = decode(text, complete~, legacy=false)
  snapshot
}

///|
/// Read one namespace with the original 0.1.0 feature and error boundaries.
pub fn parse(
  text : String,
  complete~ : Bool,
) -> @policy.Snapshot raise @policy.Problem {
  let (snapshot, namespace_name) = decode(text, complete~, legacy=true)
  fn project(rules : Array[@policy.ScopedRule]?) -> Array[@policy.Rule]? {
    rules.map(rs => {
      rs.map(
        // In legacy mode peer() requires a podSelector and rejects namespaceSelector.
        r => @policy.Rule::{
          peers: r.peers.map(p => p.pod_selector.unwrap().match_labels),
          ports: r.ports,
        },
      )
    })
  }
  {
    namespace_name,
    complete,
    pods: snapshot.pods.map(p => @policy.Pod::{
      name: p.id.name,
      labels: p.labels,
      location: p.location,
    }),
    policies: snapshot.policies.map(p => @policy.Policy::{
      name: p.id.name,
      location: p.location,
      selector: p.selector.match_labels,
      ingress: project(p.ingress),
      egress: project(p.egress),
    }),
  }
}
