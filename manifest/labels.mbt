///|
/// Kubernetes qualified label names have an optional DNS prefix. The name
/// and nonempty value allow upper case, underscores and dots internally.
fn component(s : StringView, dns~ : Bool) -> Bool {
  if s.is_empty() || (!dns && s.length() > 63) {
    return false
  }
  for i, ch in s.iter2() {
    if ch.is_ascii_lowercase() ||
      ch.is_ascii_digit() ||
      (!dns && ch.is_ascii_uppercase()) {
      continue
    }
    if i == 0 || i == s.length() - 1 {
      return false
    }
    if ch != '-' && (dns || (ch != '_' && ch != '.')) {
      return false
    }
  }
  true
}

///|
fn subdomain(s : StringView) -> Bool {
  !s.is_empty() &&
  s.length() <= 253 &&
  s.split(".").all(part => component(part, dns=true))
}

///|
fn label_key(s : String) -> Bool {
  match s.split_once("/") {
    Some((prefix, key)) => subdomain(prefix) && component(key, dns=false)
    None => component(s, dns=false)
  }
}

///|
fn labels(
  node : @yaml.Yaml,
  path : String,
) -> Map[String, String] raise @policy.Problem {
  let result = Map([])
  for key, value in mapping(node, path) {
    guard label_key(key) else {
      raise @policy.Invalid("\{path}.\{key}", "invalid label key")
    }
    guard value is String(text) &&
      (text.is_empty() || component(text, dns=false)) else {
      raise @policy.Invalid(
        "\{path}.\{key}",
        "invalid label value, expected a Kubernetes label string",
      )
    }
    result[key] = text
  }
  result
}
