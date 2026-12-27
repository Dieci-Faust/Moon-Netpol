///|
/// Kubernetes DNS-1123 label (namespace) and subdomain (object name) forms.
/// Compile the patterns once, without splitting each Pod name into substrings.
const DNS_LABEL = re"[a-z0-9]([\-a-z0-9]*[a-z0-9])?"

///|
pub fn namespace_name(s : StringView) -> Bool {
  s.length() <= 63 &&
  (lexmatch s {
    re"^" + DNS_LABEL + re"$" => true
    _ => false
  })
}

///|
pub fn subdomain(s : StringView) -> Bool {
  s.length() <= 253 &&
  (lexmatch s {
    re"^" + DNS_LABEL + re"(\.[a-z0-9]([\-a-z0-9]*[a-z0-9])?)*$" => true
    _ => false
  })
}

///|
/// Only the value may be empty. The optional key prefix is a DNS subdomain.
pub fn label_key(s : String) -> Bool {
  match s.split_once("/") {
    Some((prefix, key)) =>
      subdomain(prefix) && !key.is_empty() && label_value(key)
    None => !s.is_empty() && label_value(s)
  }
}

///|
pub fn label_value(s : StringView) -> Bool {
  s.length() <= 63 &&
  (
    s.is_empty() ||
    (lexmatch s {
      re"^[A-Za-z0-9]([\-_.A-Za-z0-9]*[A-Za-z0-9])?$" => true
      _ => false
    })
  )
}
