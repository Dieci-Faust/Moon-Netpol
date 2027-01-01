///|
test "TCP locate is one exclusive trailing triple" {
  let file = "fixtures/cross.yaml"
  let mode = "--locate"
  let triple = ["blue/p", "blue/q", "442"]
  let start = ["--compare-all", file]
  for
    tail in [
      ["--compare-all", mode, file, ..triple],
      [..start, mode],
      [..start, mode, "blue/p", "blue/q"],
      [..start, mode, ..triple, "444"],
      [..start, mode, ..triple, mode, ..triple],
      [..start, "--summary-only", mode, ..triple],
      [..start, mode, ..triple, "--summary-only"],
      [..start, mode, "blue/p", "--summary-only", "443"],
      [..start, mode, "blue/p", "blue/q", mode],
      [mode, ..triple, ..start],
      ["--matrix", mode],
      ["--batch", mode, ..triple],
      ["--compare", file, mode, ..triple],
      ["blue/p", "blue/q", mode],
    ] {
    try run(["absent.yaml", "--complete", ..tail]) catch {
      Invalid("arguments", _) => ()
      _ => fail("locate argument precedence")
    } noraise {
      _ => fail("unexpected locate invocation")
    }
  }
}

///|
test "TCP locate validates coordinates and never prints partial statistics" {
  let file = "fixtures/cross.yaml"
  let triple = ["--locate", "blue/p", "blue/q", "442"]
  let start = [file, "--complete", "--compare-all", file, "--locate"]
  for
    (args, code, prefix) in [
      ([file, "--compare-all", file, ..triple], 4, "INCOMPLETE before.snapshot"),
      ([..start, "blue/p", "red/p", "0"], 2, "INVALID locate.port"),
      ([..start, "blue/p", "red/p", "65536"], 2, "INVALID locate.port"),
      ([..start, "blue/p", "red/p", "+443"], 2, "INVALID locate.port"),
      ([..start, "blue/p", "red/p", "4294967739"], 2, "INVALID locate.port"),
      ([..start, "blue/p", "q", "443"], 2, "INVALID locate.destination"),
      (
        [..start, "blue/missing", "bad_/p", "443"],
        2,
        "INVALID locate.destination.namespace",
      ),
      ([..start, "blue/p/", "red/p", "443"], 2, "INVALID locate.source.name"),
      ([..start, "blue/missing", "red/p", "443"], 4, "INCOMPLETE locate.source"),
      (
        [..start, "blue/p", "missing/p", "443"],
        4,
        "INCOMPLETE locate.destination.namespace",
      ),
      ([..start, "blue/p", "blue/p", "443"], 3, "UNSUPPORTED locate"),
    ] {
    let (status, message) = try run(args) catch {
      problem => diagnostic(problem)
    } noraise {
      _ => fail("unexpected locate result")
    }
    guard status == code &&
      message.has_prefix(prefix) &&
      !message.contains("\n") &&
      !message.contains("same_access") else {
      fail("locate diagnostic: \{prefix}")
    }
  }
}

///|
test "TCP locate keeps the requested port distinct from the merged representative" {
  let args = [
    "fixtures/cross.yaml", "--complete", "--compare-all", "fixtures/cross-west.yaml",
  ]
  let full = run(args).split("\n").to_array()
  // Same Pod name in two namespaces, opposite direction, and a port that
  // was a boundary in the plan but is internal to the merged range.
  for
    (src, dst, port, lo, hi, change, only) in [
      ("blue/p", "blue/q", 1, 1, 442, "UNCHANGED", true),
      ("blue/p", "blue/q", 442, 1, 442, "UNCHANGED", true),
      ("blue/p", "blue/q", 443, 443, 443, "GAINED", false),
      ("blue/p", "blue/q", 444, 444, 65535, "UNCHANGED", true),
      ("blue/p", "blue/q", 65535, 444, 65535, "UNCHANGED", true),
      ("red/p", "blue/q", 443, 443, 443, "LOST", false),
      ("blue/q", "blue/p", 443, 1, 65535, "UNCHANGED", false),
      ("blue/p", "red/p", 443, 1, 65535, "UNCHANGED", false),
    ] {
    let result = run([..args, "--locate", src, dst, port.to_string()]) catch {
      _ => fail("locate rejected valid selection")
    }
    let rows = result.split("\n").to_array()
    guard rows.length() == 6 &&
      rows[0].to_owned() ==
      full[0].to_owned() + " mode=locate details=selected omitted_ranges=21" &&
      rows[1:4] == full[1:4] &&
      rows[4].to_owned() == "selected=\{src} -> \{dst} TCP \{port}" &&
      rows[5].has_prefix(
        "ports=\{lo}..\{hi} | \{src} -> \{dst} TCP \{lo} | access=\{change} |",
      ) &&
      rows[5].contains(" | evidence_only=\{only} |") &&
      full.contains(rows[5]) else {
      fail("locate report: \{src} -> \{dst} TCP \{port}")
    }
  }
}

///|
test "TCP locate rejects missing or ambiguous coverage" {
  let snapshot = read_version("fixtures/cross.yaml", "before", true)
  let first = @policy.compare_all_tcp(snapshot, snapshot).ranges[0]
  let query = first.representative.query
  for items in [[], [first, first]] {
    try locate_range(ReadOnlyArray::from_array(items[:]), query) catch {
      Unsupported("tcp.coverage", _) => ()
      _ => fail("wrong coverage diagnostic")
    } noraise {
      _ => fail("nonunique location")
    }
  }
}

///|
test "TCP locate budgets all six lines and cannot fall back to summary" {
  let report = @policy.compare_all_tcp(
    read_version("fixtures/cross.yaml", "before", true),
    read_version("fixtures/cross-west.yaml", "after", true),
  )
  let query = @policy.ScopedQuery::{
    source: { namespace_name: "blue", name: "p", },
    destination: { namespace_name: "blue", name: "q", },
    port: 442,
  }
  let mode = TcpOutput::Locate(query)
  let text = render_tcp(report, mode~)
  let bytes = @utf8.encode(text).length() - 5 + 12
  assert_eq(render_tcp(report, mode~, limit=bytes), text)
  try render_tcp(report, mode~, limit=bytes - 1) catch {
    Unsupported("tcp.output", _) => ()
    problem => raise problem
  } noraise {
    _ => fail("locate budget or silent fallback")
  }
}
