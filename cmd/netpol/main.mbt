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
      "\{e.policy}@\{e.location}.\{name} matched=[\{rules}]"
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
  let queries = match (if complete { rest[1:] } else { rest }) {
    [] => [("web", "api", 443), ("web", "api", 80), ("batch", "api", 443)]
    [src, dst, port] if !src.has_prefix("-") && !dst.has_prefix("-") => {
      guard port.iter().all(c => c.is_ascii_digit()) else {
        raise @policy.Invalid("PORT", "expected a decimal TCP port")
      }
      let n = @string.parse_int(port, radix=10) catch {
        _ => raise @policy.Invalid("PORT", "expected a decimal TCP port")
      }
      [(src, dst, n)]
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
  // Buffer the three rows so an incomplete query cannot leave a partial matrix.
  queries
  .map(query => {
    let (src, dst, port) = query
    let result = @policy.evaluate(snapshot, src, dst, port)
    let egress = describe("egress", result.egress)
    let ingress = describe("ingress", result.ingress)
    "\{src} -> \{dst} TCP \{port} \{verdict(result.allowed())} | \{egress} | \{ingress}"
  })
  .join("\n")
}

///|
fn main {
  let output = run(@env.args()[FIRST_ARG:]) catch {
    problem => {
      let (code, kind, loc, reason) = match problem {
        Invalid(loc, reason) => (2, "INVALID", loc, reason)
        Unsupported(loc, reason) => (3, "UNSUPPORTED", loc, reason)
        Incomplete(loc, reason) => (4, "INCOMPLETE", loc, reason)
      }
      println("\{kind} \{loc}: \{reason}")
      @env.exit(code)
    }
  }
  println(output)
}
