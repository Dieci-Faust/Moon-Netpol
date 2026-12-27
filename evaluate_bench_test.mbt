///|
/// Same 64 queries for each path. Build the fixture outside of timed sections.
test "bench repeated queries over 128 Pods and 50 policies" (it : @bench.T) {
  let data = example()
  for i in 3..<128 {
    let name = "worker-\{i}"
    data.pods.push({ name, labels: Some({ "role": name }), location: name, })
    if i < 50 {
      data.policies.push({
        ..data.policies[0],
        name: "ingress-\{name}",
        selector: { "role": name },
        location: name,
      })
    }
  }
  let queries : Array[@moon_netpol.Query] = []
  for i in 0..<8 {
    for j in 0..<4 {
      let destination = data.pods[if i == j { 8 } else { j }].name
      for port in [443, 80] {
        queries.push({ source: data.pods[i].name, destination, port, })
      }
    }
  }
  let expected = queries.map(q => {
    @moon_netpol.evaluate(data, q.source, q.destination, q.port)
  })
  let results = @moon_netpol.evaluate_many(data, queries)
  assert_eq(results, ReadOnlyArray::from_array(expected[:]))
  assert_eq(results.filter(d => d.allowed()).length(), 29)
  it.bench(name="64 single queries", () => {
    for q in queries {
      it.keep(
        @moon_netpol.evaluate(data, q.source, q.destination, q.port) catch {
          _ => abort("unexpected single query error")
        },
      )
    }
  })
  it.bench(name="one batch of 64", () => {
    it.keep(
      @moon_netpol.evaluate_many(data, queries) catch {
        _ => abort("unexpected batch error")
      },
    )
  })
}
