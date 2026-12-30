///|
/// Every Pod is isolated in both directions. Outgoing allows only blue
/// destinations and incoming allows only red sources. Equal halves imply
/// exactly (n/2)^2 grants in the n*(n-1) directed cells, all red -> blue.
/// Both namespaces use identical Pod and policy names.
test "bench full directed matrices with two-sided rule evidence" (it : @bench.T) {
  let sizes = [(10, 90, 25), (50, 2450, 625), (100, 9900, 2500)]
  let https = @moon_netpol.Port::new(Tcp, Some(443))
  fn to_zone(zone : String) -> @moon_netpol.ScopedRule {
    {
      peers: [
        {
          namespace_selector: Some(
            @moon_netpol.LabelSelector::new(match_labels={ "zone": zone }),
          ),
          pod_selector: None,
        },
      ],
      ports: [https],
    }
  }
  for (n, total, grants) in sizes {
    let snapshot : @moon_netpol.ClusterSnapshot = {
      complete: true,
      namespaces: [],
      pods: [],
      policies: [],
    }
    for ns in ["red", "blue"] {
      snapshot.namespaces.push({
        name: ns,
        labels: Some({ "zone": ns }),
        location: ns,
      })
      for i in 0..<(n / 2) {
        snapshot.pods.push({
          id: { namespace_name: ns, name: "p\{i}", },
          labels: Some({}),
          location: "pod",
        })
      }
      snapshot.policies.push({
        id: { namespace_name: ns, name: "gate", },
        location: "gate",
        selector: @moon_netpol.LabelSelector::new(),
        ingress: Some([to_zone("red")]),
        egress: Some([to_zone("blue")]),
      })
    }
    let rows = @moon_netpol.evaluate_matrix(snapshot, 443)
    assert_eq(rows.length(), total)
    let mut allowed = 0
    for cell in rows {
      let { query, decision, } = cell
      assert_true(decision.egress.isolated() && decision.ingress.isolated())
      assert_eq(
        decision.egress.allowed(),
        query.destination.namespace_name == "blue",
      )
      assert_eq(
        decision.ingress.allowed(),
        query.source.namespace_name == "red",
      )
      if decision.allowed() {
        allowed += 1
      }
    }
    assert_eq(allowed, grants)
    it.bench(name="M2 matrix \{n} Pods / \{total} cells", () => {
      it.keep(
        @moon_netpol.evaluate_matrix(snapshot, 443) catch {
          _ => abort("matrix failed")
        },
      )
    })
  }
}
