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
