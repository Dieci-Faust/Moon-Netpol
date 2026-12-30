///|
test "empty YAML documents preserve raw document numbers and later isolation" {
  let input = cross_text()
  let q = cross_query()
  for suffix in ["---", "---\n", "---\n# only a comment\n---\n", "...\n---\n"] {
    let data = @manifest.parse_cluster(input + "\n" + suffix, complete=true)
    let rows = @policy.evaluate_matrix(data, 443)
    assert_eq(rows.length(), 12)
    assert_eq(rows.filter(c => c.decision.allowed()).length(), 8)
    assert_eq(rows[2].decision.ingress.selected[0].location, "doc[8].spec")
  }
  let shifted = input.replace(
    old="---\napiVersion: networking",
    new="---\n# empty\n---\napiVersion: networking",
  )
  for text in [shifted, "\ufeff" + shifted.replace_all(old="\n", new="\r\n")] {
    let data = @manifest.parse_cluster(text, complete=true)
    let result = @policy.evaluate_scoped(data, { ..q, port: 80, })
    assert_false(result.egress.allowed())
    assert_false(result.ingress.allowed())
    assert_eq(result.egress.selected[0].location, "doc[8].spec")
    assert_eq(result.ingress.selected[0].location, "doc[9].spec")
  }
  let old = @manifest.parse("---\n---\n" + fixture() + "\n---\n", complete=true)
  assert_eq(
    @policy.evaluate(old, "web", "api", 443).ingress.selected[0].location,
    "doc[6].spec",
  )
  for empty in ["---", "# comment\n---\n# only comments\n---\n"] {
    assert_true(cluster_error(empty) is Incomplete("snapshot", _))
  }
  for bad in ["null", "~", "Null", "NULL", "''", "\"\"", "[]", "42", "bad"] {
    assert_true(
      cluster_error(input + "\n---\n" + bad + "\n") is Invalid("doc[9]", _),
      msg=bad,
    )
  }
  let conflict = shifted +
    "\n---\n---\napiVersion: v1\nkind: Pod\nmetadata: {namespace: red, name: p, labels: {}}\n"
  assert_true(cluster_error(conflict) is Invalid("doc[11].metadata.name", _))
}

///|
fn isolate_yaml(spec : String) -> String {
  let header =
    #|apiVersion: v1
    #|kind: Namespace
    #|metadata: {name: demo, labels: {}}
    #|---
    #|apiVersion: v1
    #|kind: Pod
    #|metadata: {namespace: demo, name: p, labels: {release: 2024-01-01}}
    #|---
    #|apiVersion: v1
    #|kind: Pod
    #|metadata: {namespace: demo, name: q, labels: {role: client}}
    #|---
    #|apiVersion: networking.k8s.io/v1
    #|kind: NetworkPolicy
    #|metadata: {namespace: demo, name: isolate}
    #|spec:
  header + "\n  " + spec.replace_all(old="\n", new="\n  ") + "\n"
}

///|
fn audit_query() -> @policy.ScopedQuery {
  {
    source: { namespace_name: "demo", name: "q", },
    destination: { namespace_name: "demo", name: "p", },
    port: 80,
  }
}

///|
fn audit_decision(text : String) -> @policy.Decision raise @policy.Problem {
  @policy.evaluate_scoped(
    @manifest.parse_cluster(text, complete=true),
    audit_query(),
  )
}

///|
test "bare dates survive upstream YAMLToJSON as strings, in keys and values" {
  let sample = isolate_yaml(
    "policyTypes: [Ingress]\npodSelector: {matchLabels: {release: \"2024-01-01\"}}\ningress: []",
  )
  for value in ["2024-01-01", "'2024-01-01'", "\"2024-01-01\""] {
    let text = sample.replace(
      old="release: 2024-01-01",
      new="release: " + value,
    )
    assert_false(audit_decision(text).allowed())
    assert_false(
      @policy.evaluate(@manifest.parse(text, complete=true), "q", "p", 80).allowed(),
    )
  }
  let dated_key = sample.replace_all(old="release:", new="2024-01-01:")
  assert_false(audit_decision(dated_key).allowed())
  let requirement = sample.replace(
    old="matchLabels: {release: \"2024-01-01\"}",
    new="matchExpressions: [{key: release, operator: In, values: [2024-01-01]}]",
  )
  assert_false(audit_decision(requirement).allowed())
  let invalid = sample.replace(
    old="release: 2024-01-01",
    new="release: 2024-01-01T00:00:00Z",
  )
  assert_true(
    cluster_error(invalid) is Invalid("doc[2].metadata.labels.release", _),
  )
}

///|
test "explicit null means unset for optional lists, selectors and ports only" {
  for spelling in ["null", "Null", "NULL", "~"] {
    fn input(spec : String) -> String {
      isolate_yaml(
        "policyTypes: [Ingress]\n" + spec.replace_all(old="@", new=spelling),
      )
    }
    for
      body in [
        "ingress: @", "ingress: []", "podSelector: @", "podSelector: {matchLabels: @}",
      ] {
      let text = input(body)
      let s = audit_decision(text)
      assert_true(s.ingress.isolated())
      assert_false(s.allowed())
      assert_false(
        @policy.evaluate(@manifest.parse(text, complete=true), "q", "p", 80).allowed(),
      )
    }
    for
      body in [
        "ingress: [{from: @, ports: @}]", "ingress: [{ports: [{protocol: @, port: @, endPort: @}]}]",
        "ingress: [{from: [{podSelector: {}, namespaceSelector: @, ipBlock: @}]}]",
        "ingress: [{from: [{podSelector: @, namespaceSelector: {}}]}]",
      ] {
      let decision = audit_decision(input(body))
      assert_true(decision.allowed())
      assert_eq(decision.ingress.selected[0].matched_rules, [0])
    }
    let egress = isolate_yaml(
      "policyTypes: [Egress]\negress: [{to: \{spelling}, ports: [{protocol: \{spelling}, port: 443}]}]",
    )
    assert_false(audit_decision(egress).egress.allowed())
    for key in ["podSelector", "namespaceSelector"] {
      assert_true(
        cluster_error(input("ingress: [{from: [{\{key}: @}]}]"))
        is Invalid("doc[4].spec.ingress[0].from[0]", _),
      )
    }
    let pod = input("ingress: @").replace(
      old="role: client",
      new="role: '\{spelling}'",
    )
    if spelling == "~" {
      assert_true(
        cluster_error(pod) is Invalid("doc[3].metadata.labels.role", _),
      )
    } else {
      assert_false(audit_decision(pod).allowed())
    }
    for key in ["name", "kind"] {
      let bad = if key == "kind" {
        input("ingress: @").replace(
          old="kind: Namespace",
          new="kind: " + spelling,
        )
      } else {
        input("ingress: @").replace(old="name: demo", new="name: " + spelling)
      }
      assert_true(cluster_error(bad) is Invalid(_, _))
    }
    for
      (labels, path) in [
        ("labels: {}", "doc[1].metadata.labels"),
        ("labels: {role: client}", "doc[3].metadata.labels"),
      ] {
      let unknown = input("ingress: @").replace(
        old=labels,
        new="labels: " + spelling,
      )
      guard cluster_error(unknown) is Incomplete(at, _) else { fail(unknown) }
      assert_eq(at, path)
    }
    let host = input("ingress: @").replace(
      old="name: q, labels: {role: client}}",
      new="name: q, labels: {role: client}}\nspec: {hostNetwork: \{spelling}}",
    )
    assert_false(audit_decision(host).allowed())
    let expr = "podSelector: {matchExpressions: [{key: release, operator: Exists, values: @}]}"
    assert_false(audit_decision(input(expr)).allowed())
    assert_false(
      audit_decision(input("podSelector: {matchExpressions: @}")).allowed(),
    )
    for op in ["In", "NotIn"] {
      assert_true(
        cluster_error(input(expr.replace(old="Exists", new=op)))
        is Invalid("doc[4].spec.podSelector.matchExpressions[0].values", _),
      )
    }
    let text = input("ingress: @")
    assert_true(
      cluster_error(
        text.replace(old="ingress: " + spelling, new="ingress: \"\{spelling}\""),
      )
      is Invalid("doc[4].spec.ingress", _),
    )
    assert_true(
      cluster_error(input("ingress: [@]"))
      is Invalid("doc[4].spec.ingress[0]", _),
    )
    assert_true(
      cluster_error(input("ingress: [{ports: [@]}]"))
      is Invalid("doc[4].spec.ingress[0].ports[0]", _),
    )
  }
}

///|
test "an explicit null peer selector must not widen a Pod-only grant" {
  let text = cross_text().replace(
    old="namespaceSelector: {matchLabels: {zone: east}}",
    new="namespaceSelector: null",
  )
  let s = @manifest.parse_cluster(text, complete=true)
  assert_false(
    @policy.evaluate_scoped(s, cross_query()).allowed(),
    msg="null peer scope",
  )
  let same_ns = {
    ..cross_query(),
    source: { namespace_name: "blue", name: "p", },
  }
  assert_true(@policy.evaluate_scoped(s, same_ns).allowed())
}

///|
test "bare empty fields cannot silently become wildcard rules" {
  for
    bad in [
      "ingress:", "ingress:\n- ports:", "ingress:\n- from:", "ingress:\n- ports:\n  - port:",
      "ingress:\n- ports:\n  - protocol:",
    ] {
    assert_true(
      cluster_error(isolate_yaml("policyTypes: [Ingress]\n" + bad))
      is Invalid(_, _),
      msg=bad,
    )
  }
  for value in ["null", "Null", "NULL"] {
    let text = isolate_yaml(
      "policyTypes: [Ingress]\npodSelector: {matchLabels: {release: '\{value}'}}",
    ).replace(old="release: 2024-01-01", new="release: \"\{value}\"")
    assert_false(audit_decision(text).allowed())
  }
}

///|
test "legacy and scoped single-namespace verdicts and rule evidence agree" {
  let text = fixture().replace(old="name: demo", new="name: demo\n  labels: {}")
  // Source-major order: web, batch, api. Only web -> api depends on port.
  let expected = [true, true, false, false, true, true]
  for
    input in [
      text,
      text.replace(old="egress: []", new="egress: NULL") + "\n---",
    ] {
    let legacy = @manifest.parse(input, complete=true)
    let scoped = @manifest.parse_cluster(input, complete=true)
    for port in [443, 80] {
      let matrix = @policy.evaluate_matrix(scoped, port)
      assert_eq(matrix.length(), expected.length())
      let queries = matrix.map(row => @policy.Query::{
        source: row.query.source.name,
        destination: row.query.destination.name,
        port,
      })
      let batch = @policy.evaluate_many(legacy, queries)
      for i, row in matrix {
        let q = queries[i]
        let old = @policy.evaluate(legacy, q.source, q.destination, port)
        assert_eq(batch[i], old)
        assert_eq(old.allowed(), expected[i] && (i != 1 || port == 443))
        assert_eq(row.decision.allowed(), old.allowed())
        for
          (a, b) in [
            (old.ingress, row.decision.ingress),
            (old.egress, row.decision.egress),
          ] {
          assert_eq(a.isolated(), b.isolated())
          assert_eq(a.allowed(), b.allowed())
          assert_eq(a.selected.length(), b.selected.length())
          for j, ev in a.selected {
            let scoped_ev = b.selected[j]
            assert_eq(scoped_ev.policy, "demo/" + ev.policy)
            assert_eq(scoped_ev.location, ev.location)
            assert_eq(scoped_ev.matched_rules, ev.matched_rules)
            assert_eq(scoped_ev.missed_rules, ev.missed_rules)
          }
        }
      }
    }
  }
}

///|
test "numeric and null spellings retain explicit conservative error classes" {
  let text = isolate_yaml(
    "policyTypes: [Ingress]\ningress: [{ports: [{port: 443}]}]",
  )
  for token in ["0443", "+443", "0x1bb"] {
    let input = text.replace(old="port: 443", new="port: " + token)
    assert_true(parse_error(input) is Unsupported(_, _), msg=token)
    assert_true(cluster_error(input) is Unsupported(_, _), msg=token)
  }
  for token in ["443.0", "\"443\"", "++443", "1__2", "1e_2"] {
    let input = text.replace(old="port: 443", new="port: " + token)
    assert_true(parse_error(input) is Invalid(_, _), msg=token)
    assert_true(cluster_error(input) is Invalid(_, _), msg=token)
  }
  let plain = text.replace(old="port: 443", new="port: 4_43")
  let s = @manifest.parse_cluster(plain, complete=true)
  assert_true(
    @policy.evaluate_scoped(s, { ..audit_query(), port: 443, }).allowed(),
  )
  assert_false(audit_decision(plain).allowed())
  for
    field in ["123: block", "role: 1", "NULL: block", "null: block", "~: block"] {
    let input = text.replace(old="role: client", new=field)
    assert_true(cluster_error(input) is Invalid(_, _), msg=field)
  }
  for spelling in ["null", "Null", "NULL", "~"] {
    let input = text.replace(old="role: client", new="role: " + spelling)
    assert_true(
      cluster_error(input) is Unsupported("doc[3].metadata.labels.role", _),
    )
    let types = text.replace(old="[Ingress]", new=spelling)
    assert_true(
      cluster_error(types) is Unsupported("doc[4].spec.policyTypes", _),
    )
  }
}

///|
test "ambiguous field names stop evaluation, label keys remain case sensitive" {
  let text = isolate_yaml(
    "policyTypes: [Ingress]\npodSelector: {matchLabels: {role: client}}",
  )
  let meta = "name: q, labels: {role: client}"
  for
    field in [
      "Labels: {extra: present}", "LABELS: null", "Labelſ: {}", "Name: other", "NAMESPACE: other",
    ] {
    let input = text.replace(old=meta, new=meta + ", " + field)
    assert_true(cluster_error(input) is Invalid(_, _), msg=field)
    assert_true(parse_error(input) is Invalid(_, _), msg=field)
  }
  for
    field in [
      "HostNetwork", "HOSTNETWORK", "hostnetwork", "HoſtNetwork", "hostNetworK",
    ] {
    let input = text.replace(
      old=meta + "}",
      new=meta + "}\nspec: {\{field}: true}",
    )
    assert_true(cluster_error(input) is Invalid(_, _), msg=field)
    assert_true(parse_error(input) is Invalid(_, _), msg=field)
  }
  let label = text.replace(
    old="release: 2024-01-01",
    new="Role: client, role: api",
  )
  assert_true(audit_decision(label).allowed())
  assert_false(
    audit_decision(
      label.replace(old="matchLabels: {role:", new="matchLabels: {Role:"),
    ).allowed(),
  )
}

///|
fn expect_invalid_in_both(text : String, path : String) -> Unit raise {
  for problem in [parse_error(text), cluster_error(text)] {
    guard problem is Invalid(at, _) else { fail(path) }
    assert_eq(at, path)
  }
}

///|
test "both profiles validate metadata even when labels do not select anything" {
  let sample = fixture()
  for
    (name, doc) in [
      ("demo", 1),
      ("allow-web-to-api", 5),
      ("deny-batch-egress", 7),
    ] {
    let path = "doc[\{doc}].metadata.labels"
    fn with_labels(value : String) -> String {
      sample.replace(
        old="name: \{name}",
        new="name: \{name}\n  labels:" + value,
      )
    }
    for
      (value, suffix) in [
        ("", ""),
        (" []", ""),
        (" {x: 1}", ".x"),
        (" {x: true}", ".x"),
        (" {bad!: ok}", ".bad!"),
        (" {x: bad!}", ".x"),
      ] {
      expect_invalid_in_both(with_labels(value), path + suffix)
    }
    let bad = with_labels(" {x: null}")
    for problem in [parse_error(bad), cluster_error(bad)] {
      guard problem is Unsupported(at, _) else { fail(path) }
      assert_eq(at, path + ".x")
    }
    for value in [" {}", " {x: 'y'}", " null", " Null", " NULL", " ~"] {
      let text = with_labels(value)
      let old = @manifest.parse(text, complete=true)
      assert_true(@policy.evaluate(old, "web", "api", 443).allowed())
      if doc != 1 {
        let input = text.replace(
          old="name: demo",
          new="name: demo\n  labels: {}",
        )
        let data = @manifest.parse_cluster(input, complete=true)
        assert_true(@policy.evaluate_matrix(data, 443)[1].decision.allowed())
      }
    }
  }
  expect_invalid_in_both(
    sample.replace(
      old="name: allow-web-to-api",
      new="name: allow-web-to-api\n  Labels: {x: z}",
    ),
    "doc[5].metadata.Labels",
  )
  let cross = cross_text().replace(
    old="name: gate",
    new="name: gate\n  labels: {x: 1}",
  )
  assert_true(cluster_error(cross) is Invalid("doc[7].metadata.labels.x", _))
}

///|
test "cluster-scoped Namespace metadata is checked before legacy projection" {
  let text = fixture()
  for value in ["", " null", " demo", " ''"] {
    let input = text.replace(
      old="name: demo",
      new="name: demo\n  namespace:" + value,
    )
    expect_invalid_in_both(input, "doc[1].metadata.namespace")
  }
  let key = "kubernetes.io/metadata.name"
  let named = text.replace(
    old="name: demo",
    new="name: demo\n  labels: {\{key}: demo}",
  )
  ignore(@manifest.parse(named, complete=true))
  expect_invalid_in_both(
    named.replace(old="\{key}: demo", new="\{key}: other"),
    "doc[1].metadata.labels." + key,
  )
}

///|
test "bare extensions are invalid before unsupported checks in both profiles" {
  let ingress = "ingress:\n- from:\n  - "
  for
    (spec, field) in [
      ("ingress:\n- ports:\n  - endPort:", "ingress[0].ports[0].endPort"),
      (ingress + "ipBlock:", "ingress[0].from[0].ipBlock"),
      (ingress + "namespaceSelector:", "ingress[0].from[0].namespaceSelector"),
      ("podSelector:\n  matchExpressions:", "podSelector.matchExpressions"),
    ] {
    let text = isolate_yaml("policyTypes: [Ingress]\n" + spec)
    expect_invalid_in_both(text, "doc[4].spec." + field)
  }
}

///|
test "explicit null extensions stay absent and legacy still rejects expression lists" {
  let sample = isolate_yaml(
    "policyTypes: [Ingress]\npodSelector: {matchExpressions: null}\ningress:\n- from: [{podSelector: {}, namespaceSelector: null, ipBlock: null}]\n  ports: [{port: 80, endPort: null}]",
  )
  for spelling in ["null", "Null", "NULL", "~"] {
    let text = sample.replace_all(old="null", new=spelling)
    assert_true(
      @policy.evaluate(@manifest.parse(text, complete=true), "q", "p", 80).allowed(),
    )
    assert_true(audit_decision(text).allowed())
  }
  let expressions = sample.replace(
    old="matchExpressions: null",
    new="matchExpressions: []",
  )
  assert_true(
    parse_error(expressions)
    is Unsupported("doc[4].spec.podSelector.matchExpressions", _),
  )
  assert_true(audit_decision(expressions).allowed())
}
