///|
priv enum Position {
  Key
  Value(String)
  Element(Int32)
}

///|
/// The loader discards scalar spelling and tags. Check those before conversion.
/// Keep the public YAML loader for decoding, multi-document handling and duplicate keys.
priv struct Guard {
  stack : Array[Position]
  mut doc : Int32
  overrides : Array[(Int32, Array[Position], @yaml.Yaml)]
  mut unsupported : Bool
}

///|
/// yaml 0.0.10 merges bare empty fields with explicit null and decodes
/// plain Null/NULL as strings. Restore only these nodes by key and index,
/// after the public loader has checked duplicate keys. Quoted text is intact.
fn Guard::restore(
  self : Guard,
  docs : Array[@yaml.Yaml],
) -> Unit raise @policy.Problem {
  for (doc, path, value) in self.overrides {
    if path.is_empty() {
      docs[doc] = value
      continue
    }
    let mut node = docs[doc]
    for i, step in path {
      let last = i + 1 == path.length()
      match (node, step) {
        (Map(m), Value(key)) if m.get(key) is Some(child) =>
          if last {
            m[key] = value
          } else {
            node = child
          }
        (Array(a), Element(j)) if j < a.length() =>
          if last {
            a[j] = value
          } else {
            node = a[j]
          }
        _ =>
          raise @policy.Invalid(
            "doc[\{doc + 1}]",
            "inconsistent YAML scalar path",
          )
      }
    }
  }
}

///|
fn decimal_shape(plain : String) -> Bool {
  lexmatch plain {
    re"^[0-9]+(\.[0-9]*)?([eE][+\-]?[0-9]+)?$" => true
    _ => false
  }
}

///|
/// Kubernetes' YAML v2 resolver removes all underscores before parsing
/// numbers. yaml 0.0.10 can instead keep e.g. 1__2 or 1e_2 as a string.
/// Ordinary decimal digit separators (4_43) already agree on both sides.
fn ambiguous_number(value : String) -> Bool {
  guard value is [c, ..] && c.is_ascii_digit() && value.contains("_") else {
    return false
  }
  lexmatch value {
    re"^[0-9]+(_[0-9]+)*$" => false
    _ => decimal_shape(value.replace_all(old="_", new=""))
  }
}

///|
/// YAML v2 removes underscores before number resolution. Check the whole
/// token so that identifiers such as 0123abc stay strings. The MoonBit YAML
/// loader also strips a lowercase prefix before parsing a signed integer,
/// so a second prefix (0x0x1bb) can otherwise become TCP port 443.
fn leading_zero_number(value : String) -> Bool {
  let plain = value.replace_all(old="_", new="")
  lexmatch plain {
    re"^0[xX][0-9a-fA-F]+$" => true
    re"^0[oO][0-7]+$" => true
    re"^0(b[+\-]?|B)[01]+$" => true
    _ => {
      guard value is ['0', prefix, .. digits] && prefix is ('x' | 'o') else {
        return decimal_shape(plain)
      }
      try
        @string.parse_int64(digits, radix=if prefix == 'x' { 16 } else { 8 })
      catch {
        _ => false
      } noraise {
        _ => true
      }
    }
  }
}

///|
impl @yaml.MarkedEventReceiver for Guard with fn on_event(self, event, mark) {
  fn stop(reason : String) -> Unit raise @yaml.YamlError {
    self.unsupported = true
    raise @yaml.YamlError(mark~, info=reason)
  }
  fn advance() -> Unit {
    let i = self.stack.length() - 1
    match self.stack.last() {
      Some(Value(_)) => self.stack[i] = Key
      Some(Element(j)) => self.stack[i] = Element(j + 1)
      _ => ()
    }
  }
  match event {
    DocumentStart => self.doc += 1
    Alias(id=_) => stop("YAML aliases are unsupported")
    MappingStart(id~, tag~) | SequenceStart(id~, tag~) => {
      if self.stack.last() is Some(Key) {
        raise @yaml.YamlError(mark~, info="expected a scalar key")
      }
      if id != 0 || tag is Some(_) {
        stop("YAML anchors and tags are unsupported")
      }
      self.stack.push(if event is MappingStart(..) { Key } else { Element(0) })
      if self.stack.length() > 64 {
        stop("YAML nesting exceeds 64 levels")
      }
    }
    MappingEnd | SequenceEnd => {
      ignore(self.stack.pop())
      advance()
    }
    Scalar(value~, style~, id~, tag~) => {
      if id != 0 ||
        tag is Some(_) ||
        (style is Plain && self.stack.last() is Some(Key) && value == "<<") {
        stop("YAML anchors, tags and merge keys are unsupported")
      }
      if style is Plain {
        // Kubernetes' YAML conversion can resolve these differently from YAML 1.2.
        match value.to_lower() {
          // yaml 0.0.10 strips one '+' before calling the signed integer
          // parser. Reject a repeated sign before it can become a valid port.
          ['+', '+', c, ..] if c.is_ascii_digit() =>
            raise @yaml.YamlError(
              mark~,
              info="invalid double sign in a numeric scalar",
            )
          "yes" | "no" | "y" | "n" | "on" | "off" =>
            stop("quote ambiguous YAML boolean-like strings")
          ['0', c, ..] if c.is_ascii_digit() || c is ('x' | 'o' | 'b' | '_') =>
            if leading_zero_number(value) {
              stop("use decimal numbers without leading zeros")
            }
          ['+', c, ..] if c.is_ascii_digit() =>
            stop("use unsigned decimal notation")
          _ if ambiguous_number(value) =>
            raise @yaml.YamlError(
              mark~,
              info="invalid numeric spelling, quote the string or use plain decimal numbers",
            )
          _ => ()
        }
      }
      if self.stack.last() is Some(Key) {
        // The loader uses "" as a pending-key sentinel.
        if value.is_empty() ||
          (style is Plain && value is ("null" | "Null" | "NULL" | "~")) {
          raise @yaml.YamlError(mark~, info="expected a nonempty string key")
        }
        self.stack[self.stack.length() - 1] = Value(value)
      } else {
        if style is Plain {
          match value {
            "" => self.overrides.push((self.doc, self.stack.copy(), BadValue))
            "Null" | "NULL" =>
              self.overrides.push((self.doc, self.stack.copy(), Null))
            _ => ()
          }
        }
        advance()
      }
    }
    _ => ()
  }
}

///|
fn documents(text : String) -> Array[@yaml.Yaml] raise @policy.Problem {
  // Scan before parsing: NUL truncates the stream, and YAML 1.1 and 1.2
  // disagree on where a comment ends at these Unicode line separators.
  for offset, c in text.iter2() {
    if c is ('\u0085' | '\u2028' | '\u2029') {
      raise @policy.Unsupported(
        "offset \{offset}",
        "ambiguous YAML line break, use LF or CRLF",
      )
    }
    if (c.is_control() && c != '\t' && c != '\r' && c != '\n') ||
      c is ('\ufffe' | '\uffff') {
      raise @policy.Invalid("offset \{offset}", "invalid raw character in YAML")
    }
  }
  // Consume just the stream signature, never a BOM within a label or key.
  let input = text.strip_prefix("\ufeff").unwrap_or(text[:])
  let limits = Guard::{ stack: [], doc: -1, overrides: [], unsupported: false, }
  let docs = try {
    @yaml.Parser::Parser(input).load(limits, true)
    @yaml.Yaml::load_from_string(input)
  } catch {
    @yaml.YamlError(mark~, info~) => {
      let path = "line \{mark.line}, column \{mark.col + 1}"
      if limits.unsupported {
        raise @policy.Unsupported(path, info)
      }
      raise @policy.Invalid(path, info)
    }
  }
  limits.restore(docs)
  docs
}

///|
fn optional_field(
  fields : Map[String, @yaml.Yaml],
  key : String,
) -> @yaml.Yaml? {
  match fields.get(key) {
    Some(Null) => None
    value => value
  }
}

///|
fn mapping(
  node : @yaml.Yaml,
  path : String,
) -> Map[String, @yaml.Yaml] raise @policy.Problem {
  guard node is Map(fields) else {
    raise @policy.Invalid(path, "expected a mapping")
  }
  fields
}

///|
fn items(
  node : @yaml.Yaml?,
  path : String,
) -> Array[@yaml.Yaml] raise @policy.Problem {
  match node {
    None | Some(Null) => []
    Some(Array(values)) => values
    _ => raise @policy.Invalid(path, "expected a list")
  }
}

///|
fn check_fields(
  fields : Map[String, @yaml.Yaml],
  allowed : Array[String],
  path : String,
) -> Unit raise @policy.Problem {
  for key, _ in fields {
    if !allowed.contains(key) {
      raise @policy.Invalid("\{path}.\{key}", "unexpected field")
    }
  }
}

///|
fn required(
  fields : Map[String, @yaml.Yaml],
  key : String,
  path : String,
) -> @yaml.Yaml raise @policy.Problem {
  guard fields.get(key) is Some(value) else {
    raise @policy.Invalid("\{path}.\{key}", "missing required field")
  }
  value
}

///|
fn string_field(
  fields : Map[String, @yaml.Yaml],
  key : String,
  path : String,
) -> String raise @policy.Problem {
  guard required(fields, key, path) is String(value) && !value.is_empty() else {
    raise @policy.Invalid("\{path}.\{key}", "expected a nonempty string")
  }
  value
}
