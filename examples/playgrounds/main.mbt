///|
let queries : Array[@netpol.Query] = [
  { source: "web", destination: "api", port: 443, },
  { source: "web", destination: "api", port: 80, },
  { source: "batch", destination: "api", port: 443, },
  { source: "web", destination: "batch", port: 443, },
]

///|
/// A separate synthetic INPUT policy with explicit example addresses.
let rules =
  #|*filter
  #|:INPUT DROP [0:0]
  #|-A INPUT -d 198.51.100.20/32 -p tcp --dport 443 -j ACCEPT
  #|-A INPUT -d 192.0.2.11/32 -p tcp --dport 443 -i demo0 -j ACCEPT
  #|COMMIT

///|
fn demo_snapshot() -> @netpol.Snapshot raise {
  let yaml = @fs.read_file_to_string("../../fixtures/policies.yaml")
  @manifest.parse(yaml, complete=true)
}

///|
fn address(pod : String) -> String raise {
  match pod {
    "web" => "192.0.2.10"
    "batch" => "192.0.2.11"
    "api" => "198.51.100.20"
    _ => fail("no example address for \{pod}")
  }
}

///|
fn packets(
  batch : Array[@netpol.Query],
  resolve~ : (String) -> String raise = address,
) -> String raise {
  // Share one ownership check across both roles and all queries in this batch.
  let owners : Map[String, String] = Map([])
  fn endpoint(pod : String) -> Json raise {
    let ip = resolve(pod)
    if owners.get(ip) is Some(other) && other != pod {
      fail("duplicate example address \{ip} for \{other} and \{pod}")
    }
    owners[ip] = pod
    Json::string(ip)
  }

  let items : Array[Json] = batch.map(q => {
    "src": endpoint(q.source),
    "dst": endpoint(q.destination),
    "proto": "tcp",
    "sport": 49152,
    "dport": Json::number(q.port.to_double()),
  })
  Json::array(items).stringify()
}

///|
/// Only the outcome can confirm a verdict. An uncertain step can name an action.
fn describe(trace : Json) -> String raise {
  guard trace is { "outcome": { "kind": String(kind), .. }, .. } else {
    fail("missing Playgrounds outcome")
  }
  let location = match trace {
    { "stopSpan": { "line": Number(n, ..), .. }, .. } => ", line \{n.to_int()}"
    _ => ""
  }
  match trace {
    { "implicitDefaultAccept": True, .. } =>
      "UNKNOWN (implicitDefaultAccept\{location})"
    {
      "implicitDefaultAccept"? : None,
      "outcome": {
        "kind": "ruleVerdict"
        | "defaultPolicy",
        "verdict": String(verdict),
        ..
      },
      ..
    } if verdict is ("ACCEPT" | "DROP" | "REJECT") =>
      "\{verdict} (\{kind}\{location})"
    { "outcome": { "reason": String(reason), .. }, .. } =>
      "UNKNOWN (\{kind}: \{reason}\{location})"
    {
      "outcome": { "kind": "uncertainMatch", .. },
      "steps": [.., { "event": { "reasons": Array(reasons), .. }, .. }],
      ..
    } if !reasons.is_empty() => {
      let detail = reasons
        .map(item => {
          match item {
            { "kind": String(reason), .. } => reason
            _ => kind
          }
        })
        .join(", ")
      "UNKNOWN (\{detail}\{location})"
    }
    _ => "UNKNOWN (\{kind}\{location})"
  }
}

///|
fn decode(raw : String, batch : Array[@netpol.Query]) -> Array[String] raise {
  let response = @json.parse(raw, reject_duplicate_keys=true)
  if response is { "error": String(message), .. } {
    fail("Playgrounds: \{message}")
  }
  guard response is { "error"? : None, "traces": Array(traces), .. } &&
    traces.length() == batch.length() else {
    fail("missing or mismatched Playgrounds traces")
  }
  traces.mapi((i, trace) => {
    let q = batch[i]
    guard trace
      is {
        "table": "filter",
        "tableIndex"? : None,
        "entryChain": "INPUT",
        "packet": {
          "sourceIp": String(src),
          "destinationIp": String(dst),
          "protocol": "tcp",
          "sourcePort": 49152,
          "destinationPort": Number(port, ..),
          "inIface": Null,
          "outIface": Null,
          ..
        },
        ..
      } &&
      src == address(q.source) &&
      dst == address(q.destination) &&
      port == q.port.to_double() else {
      fail("unexpected packet at index \{i}")
    }
    describe(trace)
  })
}

///|
priv struct Row {
  query : @netpol.Query
  decision : @netpol.Decision
  firewall : String
}

///|
fn compare(
  snapshot : @netpol.Snapshot,
  batch : Array[@netpol.Query],
  input : String,
) -> Array[Row] raise {
  guard 1 <= batch.length() && batch.length() <= 64 else {
    fail("Playgrounds expects 1 to 64 queries")
  }
  let decisions = @netpol.evaluate_many(snapshot, batch)
  let report = @engine.trace_batch(input, "ipv4", packets(batch))
  let firewall = decode(report, batch)
  guard decisions.length() == batch.length() else {
    fail("mismatched NetworkPolicy decisions")
  }
  batch.mapi((i, query) => {
    query,
    decision: decisions[i],
    firewall: firewall[i],
  })
}

///|
fn label(allowed : Bool) -> String {
  if allowed {
    "ALLOW"
  } else {
    "DENY"
  }
}

///|
fn Row::render(self : Row) -> String {
  let q = self.query
  let d = self.decision
  let policy = "\{label(d.allowed())} (egress=\{label(d.egress.allowed())}, ingress=\{label(d.ingress.allowed())})"
  "\{q.source} -> \{q.destination} TCP \{q.port} | NetworkPolicy \{policy} | INPUT \{self.firewall}"
}

///|
fn run() -> Unit raise {
  let rows = compare(demo_snapshot(), queries, rules)
  for row in rows {
    println(row.render())
  }
}

///|
fn main {
  run() catch {
    err => {
      println("ERROR \{err}")
      @env.exit(1)
    }
  }
}
