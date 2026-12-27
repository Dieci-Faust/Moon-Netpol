///|
/// Node supplies both the runtime and the script path before user arguments.
#cfg(target="js")
const FIRST_ARG = 2

///|
#cfg(not(target="js"))
const FIRST_ARG = 1

///|
fn verdict(allowed : Bool) -> String {
  if allowed {
    "ALLOW"
  } else {
    "DENY"
  }
}

///|
fn describe(name : String, side : @policy.Side) -> String {
  let selected = side.selected
    .map(e => {
      let rules = e.matched_rules.map(i => i.to_string()).join(",")
      let detail = if !e.has_rules() {
        " no-rules"
      } else if e.missed_rules.is_empty() {
        ""
      } else {
        let missed = e.missed_rules
          .map(miss => {
            match miss {
              PeerMismatch(i) => "\{i}:peer"
              PortMismatch(i) => "\{i}:port"
              PeerAndPortMismatch(i) => "\{i}:peer+port"
            }
          })
          .join(",")
        " missed=[\{missed}]"
      }
      "\{e.policy}@\{e.location}.\{name} matched=[\{rules}]\{detail}"
    })
    .join(", ")
  "\{name} \{verdict(side.allowed())} isolated=\{side.isolated()} selected=[\{selected}]"
}

///|
fn run(args : ArrayView[String]) -> String raise @policy.Problem {
  let usage = "usage: netpol FILE --complete [SOURCE DEST PORT]"
  guard args is [path, .. rest] && !path.has_prefix("-") else {
    raise @policy.Invalid("arguments", usage)
  }
  let complete = rest is ["--complete", ..]
  let queries : Array[@policy.Query] = match
    (if complete { rest[1:] } else { rest }) {
    [] =>
      [
        { source: "web", destination: "api", port: 443, },
        { source: "web", destination: "api", port: 80, },
        { source: "batch", destination: "api", port: 443, },
      ]
    [src, dst, port] if !src.has_prefix("-") && !dst.has_prefix("-") => {
      guard port.iter().all(c => c.is_ascii_digit()) else {
        raise @policy.Invalid("PORT", "expected a decimal TCP port")
      }
      let n = @string.parse_int(port, radix=10) catch {
        _ => raise @policy.Invalid("PORT", "expected a decimal TCP port")
      }
      [{ source: src, destination: dst, port: n, }]
    }
    _ => raise @policy.Invalid("arguments", usage)
  }
  let bytes = @fs.read_file_to_bytes(path) catch {
    @fs.IOError(msg) => raise @policy.Invalid(path, msg)
  }
  let text = @utf8.decode(bytes) catch {
    _ => raise @policy.Invalid(path, "expected UTF-8")
  }
  let snapshot = @manifest.parse(text, complete~)
  @policy.evaluate_many(snapshot, queries)
  .mapi((i, result) => {
    let { source, destination, port, } = queries[i]
    let egress = describe("egress", result.egress)
    let ingress = describe("ingress", result.ingress)
    "\{source} -> \{destination} TCP \{port} \{verdict(result.allowed())} | \{egress} | \{ingress}"
  })
  .join("\n")
}

///|
fn diagnostic(problem : @policy.Problem) -> (Int32, String) {
  let (code, kind, loc, reason) = match problem {
    Invalid(loc, reason) => (2, "INVALID", loc, reason)
    Unsupported(loc, reason) => (3, "UNSUPPORTED", loc, reason)
    Incomplete(loc, reason) => (4, "INCOMPLETE", loc, reason)
  }
  // Paths, field names and reasons can contain text from the input. Escape
  // only non-printable characters so one error always occupies one line.
  let message = StringBuilder()
  for ch in "\{kind} \{loc}: \{reason}" {
    if ch.is_printable() {
      message.write_char(ch)
    } else {
      message.write_string(ch.escape(quote=false))
    }
  }
  (code, message.to_string())
}

///|
fn main {
  let output = run(@env.args()[FIRST_ARG:]) catch {
    problem => {
      let (code, message) = diagnostic(problem)
      println(message)
      @env.exit(code)
    }
  }
  println(output)
}
