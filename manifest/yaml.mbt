///|
priv enum Position {
  Key
  Value
  Element
}

///|
/// The loader discards scalar spelling and tags. Check those before conversion.
/// Keep the public YAML loader for decoding, multi-document handling and duplicate keys.
priv struct Guard {
  stack : Array[Position]
  mut unsupported : Bool
}

///|
impl @yaml.MarkedEventReceiver for Guard with fn on_event(self, event, mark) {
  fn stop(reason : String) -> Unit raise @yaml.YamlError {
    self.unsupported = true
    raise @yaml.YamlError(mark~, info=reason)
  }
  // yaml 0.0.10 uses an empty string as its pending-key sentinel. Reject
  // empty keys before they can disappear, but preserve empty label values.
  fn node(key : String?) -> Unit raise @yaml.YamlError {
    let i = self.stack.length() - 1
    match self.stack.last() {
      Some(Key) => {
        guard key is Some(k) && !k.is_empty() else {
          raise @yaml.YamlError(mark~, info="expected a nonempty scalar key")
        }
        self.stack[i] = Value
      }
      Some(Value) => self.stack[i] = Key
      _ => ()
    }
  }
  match event {
    Alias(id=_) => stop("YAML aliases are unsupported")
    MappingStart(id~, tag~) | SequenceStart(id~, tag~) => {
      node(None)
      if id != 0 || tag is Some(_) {
        stop("YAML anchors and tags are unsupported")
      }
      self.stack.push(if event is MappingStart(..) { Key } else { Element })
      if self.stack.length() > 64 {
        stop("YAML nesting exceeds 64 levels")
      }
    }
    MappingEnd | SequenceEnd => ignore(self.stack.pop())
    Scalar(value~, style~, id~, tag~) => {
      node(Some(value))
      if id != 0 || tag is Some(_) || value == "<<" {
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
          "yes" | "no" | "y" | "n" | "on" | "off" | "null" =>
            stop("quote ambiguous YAML boolean-like or null-like strings")
          ['0', c, ..] if c.is_ascii_digit() ||
            c == 'x' ||
            c == 'o' ||
            c == 'b' ||
            c == '_' => stop("use decimal numbers without leading zeros")
          ['+', c, ..] if c.is_ascii_digit() =>
            stop("use unsigned decimal notation")
          _ => ()
        }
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
  let limits = Guard::{ stack: [], unsupported: false, }
  try {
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
    None => []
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
