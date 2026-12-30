///|
/// Identity within a resource kind. Names may recur in other namespaces.
#derive(Eq, Hash, Debug)
pub(all) struct NamespacedName {
  namespace_name : String
  name : String
}

///|
pub fn NamespacedName::qualified(self : NamespacedName) -> String {
  "\{self.namespace_name}/\{self.name}"
}

///|
/// None is unknown. Some({}) declares no user labels. The API-assigned
/// kubernetes.io/metadata.name is derived only for known namespace labels.
pub(all) struct Namespace {
  name : String
  labels : Map[String, String]?
  location : String
}

///|
pub(all) struct ScopedPod {
  id : NamespacedName
  labels : Map[String, String]?
  location : String
}

///|
pub(all) enum Operator {
  In
  NotIn
  Exists
  DoesNotExist
}

///|
pub(all) struct Requirement {
  key : String
  op : Operator
  values : Array[String]
}

///|
pub(all) struct LabelSelector {
  match_labels : Map[String, String]
  match_expressions : Array[Requirement]
}

///|
pub fn LabelSelector::new(
  match_labels~ : Map[String, String] = {},
  match_expressions~ : Array[Requirement] = [],
) -> LabelSelector {
  { match_labels, match_expressions, }
}

///|
/// At least one selector must be present. None and Some(empty) have different scope.
pub(all) struct Peer {
  namespace_selector : LabelSelector?
  pod_selector : LabelSelector?
}

///|
pub(all) struct ScopedRule {
  peers : Array[Peer]
  ports : Array[Port]
}

///|
/// The policy can isolate only Pods in id.namespace_name. Location is the spec path.
pub(all) struct ScopedPolicy {
  id : NamespacedName
  location : String
  selector : LabelSelector
  ingress : Array[ScopedRule]?
  egress : Array[ScopedRule]?
}

///|
/// Complete attests to all relevant Pods and the entire policy inventory
/// for every listed namespace. Validation checks references and label knowledge.
pub(all) struct ClusterSnapshot {
  complete : Bool
  namespaces : Array[Namespace]
  pods : Array[ScopedPod]
  policies : Array[ScopedPolicy]
}

///|
#derive(Eq, Debug)
pub(all) struct ScopedQuery {
  source : NamespacedName
  destination : NamespacedName
  port : Int32
}
