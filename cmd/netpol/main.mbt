///|
/// Node supplies both the runtime and the script path before user arguments.
#cfg(target="js")
const FIRST_ARG = 2

///|
#cfg(not(target="js"))
const FIRST_ARG = 1

///|
fn tcp_number(port : String, path : String) -> Int32 raise @policy.Problem {
  guard port.iter().all(c => c.is_ascii_digit()) else {
    raise @policy.Invalid(path, "expected a decimal TCP port")
  }
  @string.parse_int(port, radix=10) catch {
    _ => raise @policy.Invalid(path, "expected a decimal TCP port")
  }
}

///|
fn qualified(
  value : String,
  path : String,
) -> @policy.NamespacedName raise @policy.Problem {
  guard value.split_once("/") is Some((ns, name)) else {
    raise @policy.Invalid(path, "expected namespace/name")
  }
  { namespace_name: ns.to_owned(), name: name.to_owned(), }
}

///|
fn render(
  source : String,
  destination : String,
  port : Int32,
  result : @policy.Decision,
) -> String {
  "\{source} -> \{destination} TCP \{port} \{describe_decision(result)}"
}

///|
fn render_scoped(q : @policy.ScopedQuery, result : @policy.Decision) -> String {
  render(q.source.qualified(), q.destination.qualified(), q.port, result)
}

///|
fn read_input(path : String) -> String raise @policy.Problem {
  let bytes = @fs.read_file_to_bytes(path) catch {
    @fs.IOError(msg) => raise @policy.Invalid(path, msg)
  }
  @utf8.decode(bytes) catch {
    _ => raise @policy.Invalid(path, "expected UTF-8")
  }
}

///|
fn scoped_queries(
  triples : ArrayView[String],
  usage : String,
) -> Array[@policy.ScopedQuery] raise @policy.Problem {
  guard !triples.is_empty() && triples.length() % 3 == 0 else {
    raise @policy.Invalid("arguments", usage)
  }
  Array::makei(triples.length() / 3, i => {
    let at = "queries[\{i}]"
    {
      source: qualified(triples[i * 3], "\{at}.source"),
      destination: qualified(triples[i * 3 + 1], "\{at}.destination"),
      port: tcp_number(triples[i * 3 + 2], "\{at}.port"),
    }
  })
}

///|
fn read_version(
  path : String,
  version : String,
  complete : Bool,
) -> @policy.ClusterSnapshot raise @policy.Problem {
  @manifest.parse_cluster(read_input(path), complete~) catch {
    Invalid(at, reason) => raise @policy.Invalid("\{version}.\{at}", reason)
    Unsupported(at, reason) =>
      raise @policy.Unsupported("\{version}.\{at}", reason)
    Incomplete(at, reason) =>
      raise @policy.Incomplete("\{version}.\{at}", reason)
  }
}

///|
fn run(args : ArrayView[String]) -> String raise @policy.Problem {
  let usage = "usage: netpol FILE --complete [SOURCE DEST PORT | --batch NS/POD NS/POD PORT ... | --matrix PORT | --compare OTHER NS/POD NS/POD PORT ... | --compare-all OTHER [--summary-only | --locate NS/POD NS/POD PORT]]"
  guard args is [path, .. rest] && !path.has_prefix("-") else {
    raise @policy.Invalid("arguments", usage)
  }
  let complete = rest is ["--complete", ..]
  let params = if complete { rest[1:] } else { rest }
  if params is ["--compare-all", .. tail] {
    guard tail is [other, .. options] && !other.has_prefix("-") else {
      raise @policy.Invalid("arguments", usage)
    }
    let mode : TcpOutput = match options {
      [] => Full
      ["--summary-only"] => Summary
      ["--locate", src, dst, port] if !options[1:].any(s => s.has_prefix("--")) =>
        Locate({
          source: qualified(src, "locate.source"),
          destination: qualified(dst, "locate.destination"),
          port: tcp_number(port, "locate.port"),
        })
      _ => raise @policy.Invalid("arguments", usage)
    }
    let before = read_version(path, "before", complete)
    let after = read_version(other, "after", complete)
    let report = @policy.compare_all_tcp(before, after)
    if mode is Locate(query) {
      check_location(before, query)
    }
    return render_tcp(report, mode~)
  }
  guard !params.contains("--summary-only") && !params.contains("--locate") else {
    raise @policy.Invalid("arguments", usage)
  }
  if params is ["--compare", .. tail] {
    guard tail is [other, .. triples] && !other.has_prefix("-") else {
      raise @policy.Invalid("arguments", usage)
    }
    let queries = scoped_queries(triples, usage)
    let before = read_version(path, "before", complete)
    let after = read_version(other, "after", complete)
    return @policy.compare_scoped_many(before, after, queries)
      .map(render_comparison)
      .join("\n")
  }
  if params is ["--matrix", value] {
    let port = tcp_number(value, "matrix.port")
    let snapshot = @manifest.parse_cluster(read_input(path), complete~)
    return @policy.evaluate_matrix(snapshot, port)
      .map(cell => render_scoped(cell.query, cell.decision))
      .join("\n")
  }
  let scoped = match params {
    ["--batch", .. triples] => Some(triples)
    [src, dst, _] if src.contains("/") || dst.contains("/") => Some(params)
    _ => None
  }
  if scoped is Some(triples) {
    let queries = scoped_queries(triples, usage)
    let snapshot = @manifest.parse_cluster(read_input(path), complete~)
    return @policy.evaluate_scoped_many(snapshot, queries)
      .mapi((i, result) => render_scoped(queries[i], result))
      .join("\n")
  }
  let queries : Array[@policy.Query] = match params {
    [] =>
      [
        { source: "web", destination: "api", port: 443, },
        { source: "web", destination: "api", port: 80, },
        { source: "batch", destination: "api", port: 443, },
      ]
    [src, dst, port] if !src.has_prefix("-") && !dst.has_prefix("-") =>
      [{ source: src, destination: dst, port: tcp_number(port, "PORT"), }]
    _ => raise @policy.Invalid("arguments", usage)
  }
  let snapshot = @manifest.parse(read_input(path), complete~)
  @policy.evaluate_many(snapshot, queries)
  .mapi((i, result) => {
    let { source, destination, port, } = queries[i]
    render(source, destination, port, result)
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
  if !output.is_empty() {
    println(output)
  }
}
