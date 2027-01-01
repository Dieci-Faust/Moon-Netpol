///|
test "TCP CLI reports the whole domain and replays the changed representatives" {
  let a = "fixtures/cross.yaml"
  let b = "fixtures/cross-west.yaml"
  let text = run([a, "--complete", "--compare-all", b])
  let lines = text.split("\n").to_array()
  assert_eq(lines.length(), 26)
  assert_eq(
    lines[0].to_owned(),
    "TCP 1..65535 pairs=12 covered=786420 representatives=36 evidence_units=72 ranges=22 same_access=false evidence_only=131068",
  )
  assert_eq(
    lines[1].to_owned(),
    "final before_allowed=458746 before_denied=327674 after_allowed=458746 after_denied=327674 gained=1 lost=1 unchanged=786418",
  )
  for source in ["red/p", "blue/p"] {
    let replay = run([a, "--complete", "--compare", b, source, "blue/q", "443"])
    assert_true(text.contains("ports=443..443 | " + replay + "\n"))
  }
  let report = @policy.compare_all_tcp(
    read_version(a, "before", true),
    read_version(b, "after", true),
  )
  let bytes = @utf8.encode(text).length() + 1 + lines.length()
  assert_eq(render_tcp(report, limit=bytes), text)
  let result = try render_tcp(report, limit=bytes - 1) catch {
    problem => diagnostic(problem)
  } noraise {
    output => (0, output)
  }
  assert_eq(result.0, 3)
  assert_true(result.1.has_prefix("UNSUPPORTED tcp.output"))
  assert_false(result.1.contains("same_access") || result.1.contains("\n"))
}

///|
test "TCP CLI rejects missing or extra arguments and incomplete versions atomically" {
  let path = "fixtures/cross.yaml"
  let first = [path, "--complete", "--compare-all"]
  for
    (args, code, prefix) in [
      (first, 2, "INVALID arguments"),
      ([..first, "--matrix"], 2, "INVALID arguments"),
      ([..first, path, "443"], 2, "INVALID arguments"),
      ([..first, "fixtures/absent.yaml"], 2, "INVALID after."),
      ([..first, "fixtures/policies.yaml"], 4, "INCOMPLETE after.doc[1]"),
      ([path, "--compare-all", path], 4, "INCOMPLETE before.snapshot"),
    ] {
    let result = try run(args) catch {
      problem => diagnostic(problem)
    } noraise {
      output => (0, output)
    }
    assert_eq(result.0, code)
    assert_true(result.1.has_prefix(prefix))
    assert_false(result.1.contains("\n") || result.1.contains("same_access"))
  }
}

///|
test "TCP summary is an explicit trailing option for compare-all only" {
  let file = "fixtures/cross.yaml"
  let flag = "--summary-only"
  let args = [file, "--complete", "--compare-all"]
  for
    tail in [
      ["--compare-all", flag],
      ["--compare-all", flag, file],
      ["--compare-all", file, flag, flag],
      ["--compare-all", file, "--summary"],
      ["--compare-all", file, flag, "443"],
      [flag, "--compare-all", file],
      ["--matrix", "443", flag],
      ["--matrix", flag],
      ["--batch", "red/p", "blue/q", flag],
      ["--compare", file, "red/p", "blue/q", "443", flag],
      ["red/p", "blue/q", flag],
    ] {
    // A malformed invocation must fail before trying to read either file.
    try run(["fixtures/absent.yaml", "--complete", ..tail]) catch {
      Invalid("arguments", _) => ()
      _ => fail("summary argument precedence")
    } noraise {
      _ => fail("unexpected summary invocation")
    }
  }
  for
    (input, code, prefix) in [
      ([file, "--compare-all", file, flag], 4, "INCOMPLETE before.snapshot"),
      ([..args, "fixtures/absent.yaml", flag], 2, "INVALID after."),
      ([..args, "fixtures/policies.yaml", flag], 4, "INCOMPLETE after.doc[1]"),
    ] {
    try run(input) catch {
      problem => {
        let (status, message) = diagnostic(problem)
        assert_eq(status, code)
        assert_true(message.has_prefix(prefix))
        assert_false(message.contains("\n") || message.contains("same_access"))
      }
    } noraise {
      _ => fail("expected snapshot error")
    }
  }
}

///|
test "TCP summary counts every point and omits every merged interval" {
  let base = "fixtures/cross.yaml"
  let other = "fixtures/cross-west.yaml"
  let args = [base, "--complete", "--compare-all", other]
  let expected =
    #|TCP 1..65535 pairs=12 covered=786420 representatives=36 evidence_units=72 ranges=22 same_access=false evidence_only=131068 mode=summary-only details=omitted omitted_ranges=22
    #|final before_allowed=458746 before_denied=327674 after_allowed=458746 after_denied=327674 gained=1 lost=1 unchanged=786418
    #|egress before_allowed=589816 before_denied=196604 after_allowed=589816 after_denied=196604 gained=0 lost=0 unchanged=786420 isolation_changed=0 evidence_changed=0
    #|ingress before_allowed=589816 before_denied=196604 after_allowed=589816 after_denied=196604 gained=1 lost=1 unchanged=786418 isolation_changed=0 evidence_changed=131070
  guard run([..args, "--summary-only"]) == expected else {
    fail("summary fields or omitted intervals")
  }
  let full = run(args)
  guard full.split("\n").count() == 26 && !full.contains("omitted") else {
    fail("default must keep details")
  }
}

///|
test "TCP summary reserves its own bytes including the last newline" {
  let report = @policy.compare_all_tcp(
    read_version("fixtures/cross.yaml", "before", true),
    read_version("fixtures/cross-west.yaml", "after", true),
  )
  let text = render_tcp(report, summary_only=true)
  // Four lines, with three LF separators in the string and four CRLF on the wire.
  let bytes = @utf8.encode(text).length() - 3 + 8
  assert_eq(render_tcp(report, summary_only=true, limit=bytes), text)
  for (summary_only, limit) in [(true, bytes - 1), (false, bytes)] {
    try render_tcp(report, summary_only~, limit~) catch {
      Unsupported("tcp.output", _) => ()
      problem => raise problem
    } noraise {
      _ => fail("output budget or silent fallback")
    }
  }
}
