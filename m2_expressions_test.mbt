///|
/// M = missing, E = empty string, X and Y = the two nonempty values.
/// Each set of accepted states is written out independently of the matcher.
/// Check every ordered pair, including duplicates and contradictions.
test "M2 expression truth sets in subjects, peer namespaces and peer Pods" {
  let key = "k"
  let requirements : Array[(@moon_netpol.Requirement, String)] = [
    ({ key, op: In, values: [""], }, "E"),
    ({ key, op: In, values: ["x"], }, "X"),
    ({ key, op: In, values: ["", "y"], }, "EY"),
    ({ key, op: NotIn, values: [""], }, "MXY"),
    ({ key, op: NotIn, values: ["x"], }, "MEY"),
    ({ key, op: NotIn, values: ["", "y"], }, "MX"),
    ({ key, op: Exists, values: [], }, "EXY"),
    ({ key, op: DoesNotExist, values: [], }, "M"),
  ]
  let states : Array[(Map[String, String], String)] = [
    (Map([]), "M"),
    ({ "k": "" }, "E"),
    ({ "k": "x" }, "X"),
    ({ "k": "y" }, "Y"),
  ]
  let constraints : Array[(Map[String, String], String)] = [
    (Map([]), "MEXY"),
    ({ "k": "" }, "E"),
    ({ "k": "x" }, "X"),
  ]
  let s = two_spaces()
  let query = red_to_blue()
  let any = @moon_netpol.LabelSelector::new()
  let mut count = 0
  for (first, a) in requirements {
    for (second, b) in requirements {
      for (match_labels, base) in constraints {
        let selector = @moon_netpol.LabelSelector::new(match_labels~, match_expressions=[
          first, second,
        ])
        for (values, state) in states {
          let hit = base.contains(state) &&
            a.contains(state) &&
            b.contains(state)
          let msg = "sets=\{base}/\{a}/\{b}, state=\{state}"

          // Matching the policy subject isolates blue/p without a grant.
          s.pods[0] = { ..s.pods[0], labels: Some({}), }
          s.pods[1] = { ..s.pods[1], labels: Some(values), }
          s.policies[1] = { ..s.policies[1], selector, ingress: Some([]), }
          let subject = @moon_netpol.evaluate_scoped(s, query)
          assert_eq(subject.ingress.isolated(), hit, msg~)
          assert_eq(subject.allowed(), !hit, msg~)
          count += 1

          // For peers the subject is always isolated. Only a hit grants access.
          s.pods[1] = { ..s.pods[1], labels: Some({}), }
          for on_ns in [true, false] {
            s.namespaces[0] = {
              ..s.namespaces[0],
              labels: Some(if on_ns { values } else { Map([]) }),
            }
            s.pods[0] = {
              ..s.pods[0],
              labels: Some(if on_ns { Map([]) } else { values }),
            }
            let peer : @moon_netpol.Peer = {
              namespace_selector: Some(if on_ns { selector } else { any }),
              pod_selector: Some(if on_ns { any } else { selector }),
            }
            s.policies[1] = {
              ..s.policies[1],
              selector: any,
              ingress: Some([{ peers: [peer], ports: [], }]),
            }
            let decision = @moon_netpol.evaluate_scoped(s, query)
            assert_true(decision.ingress.isolated(), msg~)
            assert_eq(decision.allowed(), hit, msg="\{msg}, on_ns=\{on_ns}")
            count += 1
          }
        }
      }
    }
  }
  assert_eq(count, 2304)
}
