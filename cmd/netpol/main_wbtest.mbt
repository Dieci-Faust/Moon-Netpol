///|
test "diagnostic fields cannot write a second row or terminal controls" {
  let (code, message) = diagnostic(
    Unsupported("doc[1].kind", "A\nweb -> api TCP 443 ALLOW\nB"),
  )
  assert_eq(code, 3)
  assert_eq(
    message, "UNSUPPORTED doc[1].kind: A\\nweb -> api TCP 443 ALLOW\\nB",
  )
  for
    control in [
      "\r", "\n", "\t", "\u0000", "\u001b", "\u0085", "\u2028", "\u2029", "\u202e",
    ] {
    let (code, line) = diagnostic(Invalid("key" + control, "value" + control))
    assert_eq(code, 2)
    assert_false(line.contains(control))
  }
  let plain = diagnostic(Incomplete("doc[3].metadata.labels", "缺少标签"))
  assert_eq(plain, (4, "INCOMPLETE doc[3].metadata.labels: 缺少标签"))
}

///|
test "scoped CLI keeps identity, order, duplicate rows and matrix evidence" {
  let path = "fixtures/cross.yaml"
  let one = run([path, "--complete", "red/p", "blue/q", "443"])
  assert_eq(
    one, "red/p -> blue/q TCP 443 ALLOW | egress ALLOW isolated=true selected=[red/gate@doc[7].spec.egress matched=[0]] | ingress ALLOW isolated=true selected=[blue/gate@doc[8].spec.ingress matched=[0]]",
  )
  let batch = run([
    path, "--complete", "--batch", "red/p", "blue/q", "443", "blue/p", "blue/q",
    "80", "red/p", "blue/q", "443",
  ])
  let miss = "blue/p -> blue/q TCP 80 DENY | egress ALLOW isolated=false selected=[] | ingress DENY isolated=true selected=[blue/gate@doc[8].spec.ingress matched=[] missed=[0:peer+port]]"
  assert_eq(batch, "\{one}\n\{miss}\n\{one}")
  let matrix = run([path, "--complete", "--matrix", "443"])
    .split("\n")
    .to_array()
  assert_eq(matrix.length(), 12)
  assert_eq(matrix[2].to_owned(), one)
}

///|
test "CLI batch errors never return rows and retain failure categories" {
  let path = "fixtures/cross.yaml"
  for
    (args, code, prefix) in [
      (["--batch"], 2, "INVALID arguments"),
      (["--batch", "red/p", "blue/q", "443", "blue/p"], 2, "INVALID arguments"),
      (["red/p", "q", "443"], 2, "INVALID queries[0].destination"),
      (
        ["--batch", "red/p", "blue/q", "443", "blue/p", "red/q", "-1"],
        2,
        "INVALID queries[1].port",
      ),
      (
        ["--batch", "red/p", "blue/q", "443", "blue/p", "blue/p", "80"],
        3,
        "UNSUPPORTED queries[1]",
      ),
      (
        ["--batch", "red/p", "blue/q", "443", "blue/p", "red/missing", "80"],
        4,
        "INCOMPLETE queries[1].destination",
      ),
      (["--matrix", "65536"], 2, "INVALID matrix.port"),
      (["--matrix", "bad"], 2, "INVALID matrix.port"),
    ] {
    let result = try run([path, "--complete", ..args]) catch {
      problem => diagnostic(problem)
    } noraise {
      output => (0, output)
    }
    assert_eq(result.0, code)
    assert_true(result.1.has_prefix(prefix))
    assert_false(result.1.contains("\n"))
    assert_false(result.1.contains("TCP 443"))
  }
}

///|
test "CLI decimal ports and mixed syntax errors are checked before lookup" {
  fn invalid(args : Array[String], path : String) -> Unit raise {
    try run(args) catch {
      Invalid(at, _) => assert_eq(at, path)
      problem => raise problem
    } noraise {
      _ => fail("expected invalid argument")
    }
  }
  let old = "fixtures/policies.yaml"
  let cross = "fixtures/cross.yaml"
  assert_true(
    run([old, "--complete", "web", "api", "0443"]).has_prefix(
      "web -> api TCP 443 ALLOW",
    ),
  )
  assert_eq(
    run([cross, "--complete", "--matrix", "0443"]),
    run([cross, "--complete", "--matrix", "443"]),
  )
  for token in ["4_43", "+443", "0x1bb", "４４３"] {
    invalid([old, "--complete", "web", "api", token], "PORT")
    invalid([cross, "--complete", "--matrix", token], "matrix.port")
  }
  invalid(
    [old, "--complete", "missing", "Bad", "443"],
    "queries[0].destination",
  )
  invalid(
    [
      cross, "--complete", "--batch", "red/p", "blue/q", "443", "red/missing", "red/Bad",
      "443",
    ],
    "queries[1].destination.name",
  )
}

///|
test "legacy default matrix, single lookup and argument errors" {
  let path = "fixtures/policies.yaml"
  let rows = run([path, "--complete"]).split("\n").to_array()
  assert_eq(rows.length(), 3)
  assert_true(rows[0].has_prefix("web -> api TCP 443 ALLOW"))
  assert_true(
    rows[1].contains(
      "allow-web-to-api@doc[5].spec.ingress matched=[] missed=[0:port]",
    ),
  )
  assert_true(
    rows[2].contains("deny-batch-egress@doc[7].spec.egress matched=[] no-rules"),
  )
  assert_eq(
    run([path, "--complete", "batch", "api", "443"]),
    rows[2].to_owned(),
  )
  for
    (args, code) in [
      ([], 2),
      ([path], 4),
      ([path, "--complete", "web"], 2),
      ([path, "--complete", "web", "api", "4294967739"], 2),
      (["fixtures/nonexistent-file.yaml", "--complete"], 2),
      (["fixtures/cross.yaml", "--matrix", "443"], 4),
      (["fixtures/cross.yaml", "--complete", "p", "q", "443"], 3),
    ] {
    let status = try run(args) catch {
      problem => diagnostic(problem).0
    } noraise {
      _ => 0
    }
    assert_eq(status, code)
  }
}
