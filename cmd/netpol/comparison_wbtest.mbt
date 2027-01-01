///|
test "compare CLI binds query, transition and both traces to one row" {
  let base = "fixtures/cross.yaml"
  let changed = "fixtures/cross-local.yaml"
  let args = [base, "--complete", "--compare", changed]
  let lost = run([..args, "red/p", "blue/q", "443"])
  let out = "egress ALLOW isolated=true selected=[red/gate@doc[7].spec.egress matched=[0]]"
  let hit = "ingress ALLOW isolated=true selected=[blue/gate@doc[8].spec.ingress matched=[0]]"
  let miss = "ingress DENY isolated=true selected=[blue/gate@doc[8].spec.ingress matched=[] missed=[0:peer]]"
  assert_eq(
    lost,
    "red/p -> blue/q TCP 443 | access=LOST | egress=UNCHANGED isolation_changed=false evidence_changed=false | ingress=LOST isolation_changed=false evidence_changed=true | evidence_only=false | before ALLOW | \{out} | \{hit} | after DENY | \{out} | \{miss}",
  )
  let gained = run([..args, "blue/p", "blue/q", "443"])
  assert_true(gained.has_prefix("blue/p -> blue/q TCP 443 | access=GAINED"))
  assert_true(
    gained.contains(
      "before DENY | egress ALLOW isolated=false selected=[] | \{miss}",
    ),
  )
  assert_true(
    gained.has_suffix(
      "after ALLOW | egress ALLOW isolated=false selected=[] | \{hit}",
    ),
  )
  assert_eq(
    run(
      [
        ..args, "blue/p", "blue/q", "443", "red/p", "blue/q", "0443", "blue/p", "blue/q",
        "443",
      ],
    ),
    "\{gained}\n\{lost}\n\{gained}",
  )
  let port80 = run([..args, "red/p", "blue/q", "80"])
  assert_true(
    port80.contains(
      "ingress=UNCHANGED isolation_changed=false evidence_changed=true | evidence_only=true",
    ),
  )
  assert_true(port80.contains("missed=[0:port]] | after DENY"))
  assert_true(port80.has_suffix("missed=[0:peer+port]]"))
}

///|
test "compare CLI reports a single diagnostic without prior rows" {
  let path = "fixtures/cross.yaml"
  let other = "fixtures/cross-local.yaml"
  let q = ["red/p", "blue/q", "443"]
  let first = [path, "--complete", "--compare", other, ..q]
  for
    (args, code, prefix) in [
      ([path, "--complete", "--compare"], 2, "INVALID arguments"),
      ([path, "--complete", "--compare", other], 2, "INVALID arguments"),
      ([path, "--compare", other, ..q], 4, "INCOMPLETE before.snapshot"),
      (
        [path, "--complete", "--compare", "fixtures/policies.yaml", ..q],
        4,
        "INCOMPLETE after.doc[1].metadata.labels",
      ),
      (
        [path, "--complete", "--compare", "fixtures/does-not-exist.yaml", ..q],
        2,
        "INVALID after.",
      ),
      ([..first, "red/p"], 2, "INVALID arguments"),
      ([..first, "red/p", "q", "443"], 2, "INVALID queries[1].destination"),
      ([..first, "red/p", "blue/q", "0"], 2, "INVALID queries[1].port"),
      ([..first, "red/p", "red/p", "443"], 3, "UNSUPPORTED queries[1]"),
      (
        [..first, "red/p", "blue/absent", "443"],
        4,
        "INCOMPLETE queries[1].destination",
      ),
    ] {
    let result = try run(args) catch {
      problem => diagnostic(problem)
    } noraise {
      output => (0, output)
    }
    assert_eq(result.0, code)
    assert_true(result.1.has_prefix(prefix), msg=prefix)
    assert_false(result.1.contains("\n") || result.1.contains("access="))
  }
}
