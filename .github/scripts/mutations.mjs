// Run with node .github/scripts/mutations.mjs. All edits stay in a fresh copy.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const model = [
  ["peer-intersection", "cluster_policy.mbt", "namespace_ok &&", "namespace_ok ||"],
  ["peer-union", "cluster_policy.mbt", "rule.peers.any(peer", "rule.peers.all(peer"],
  ["pod-leak", "cluster_policy.mbt", "subject_ns == other.id.namespace_name", "subject_ns == subject_ns"],
  ["wrong-namespace-labels", "cluster_policy.mbt", "s.matches_labels(other.ns.labels)", "s.matches_labels(other.labels)"],
  ["notin-missing", "cluster_policy.mbt", "NotIn | DoesNotExist, None", "DoesNotExist, None"],
  ["notin-value", "cluster_policy.mbt", "!req.values.contains(value)", "req.values.contains(value)"],
  ["label-expression-union", "cluster_policy.mbt", "matches(self.match_labels, labels) &&", "matches(self.match_labels, labels) ||"],
  ["direction-cache", "cluster_policy.mbt", "Ingress => self.ingress", "Ingress => self.egress"],
  ["namespace-cache", "cluster_policy.mbt", "cache.get_or_init(subject.id,", 'cache.get_or_init({..subject.id,namespace_name:"x"},'],
  ["partial-policy-id", "cluster_policy.mbt", "policy: policy.id.qualified(),", "policy: policy.id.name,"],
  ["wrong-direction", "cluster_policy.mbt", "ingress: self.side(Ingress, dst, src, port)", "ingress: self.side(Egress, dst, src, port)"],
  ["skip-first-hit", "policy.mbt", "(true, true) => hits.push(j)", "(true, true) => if j > 0 { hits.push(j) }"],
  ["wrong-reason", "policy.mbt", "RuleMiss::PeerAndPortMismatch(j)", "RuleMiss::PeerMismatch(j)"],
  ["either-side", "model.mbt", "self.egress.allowed() && self.ingress.allowed()", "self.egress.allowed() || self.ingress.allowed()"],
  ["policy-intersection", "model.mbt", "self.selected.any(e", "self.selected.all(e"],
];
const requirements = [
  ["ignore-operator-arity", "cluster_validation.mbt", "if item.values.is_empty()", "if item.values.length() < 0"],
  ["ignore-existence-arity", "cluster_validation.mbt", "if !item.values.is_empty()", "if item.values.length() < 0"],
  ["ignore-values", "cluster_validation.mbt", "guard @syntax.label_value(value) else", "guard value == value else"],
  ["ignore-key", "cluster_validation.mbt", "guard @syntax.label_key(item.key) else", "guard item.key == item.key else"],
];
const peers = [
  ["accept-empty-peer", "cluster_validation.mbt",
    "guard peer.namespace_selector is Some(_) || peer.pod_selector is Some(_) else",
    "guard peer.namespace_selector is Some(_) || peer.namespace_selector is None else"],
];
const validationFailure = / FAILED: expected error, but no error is raised/;
const groups = [
  ["cmd/netpol/locate_wbtest.mbt", "TCP locate is one exclusive trailing triple", / FAILED: locate argument precedence/, [
    ["locate-mixed-modes", "cmd/netpol/main.mbt", '!params.contains("--locate")', "true"],
    ["locate-nested-flag", "cmd/netpol/main.mbt", '!options[1:].any(s => s.has_prefix("--"))', "true"],
  ]],
  ["cmd/netpol/locate_wbtest.mbt", "TCP locate validates coordinates and never prints partial statistics", / FAILED: locate diagnostic: (INVALID locate\.port|UNSUPPORTED locate)/, [
    ["locate-self", "cmd/netpol/tcp.mbt", "query.source != query.destination", "true"],
    ["locate-zero", "cmd/netpol/tcp.mbt", "query.port >= 1", "query.port >= 0"],
  ]],
  ["cmd/netpol/locate_wbtest.mbt", "TCP locate keeps the requested port distinct from the merged representative", / FAILED: locate (report:|rejected valid selection)/, [
    ["locate-source-namespace", "cmd/netpol/tcp.mbt", "first.source == query.source", "first.source.name == query.source.name"],
    ["locate-destination-namespace", "cmd/netpol/tcp.mbt", "first.destination == query.destination", "first.destination.name == query.destination.name"],
    ["locate-open-left", "cmd/netpol/tcp.mbt", "first.port <= query.port", "first.port < query.port"],
    ["locate-open-right", "cmd/netpol/tcp.mbt", "query.port <= span.last_port", "query.port < span.last_port"],
    ["locate-omits-all", "cmd/netpol/tcp.mbt", "omitted_ranges=\\{ranges - 1}", "omitted_ranges=\\{ranges}"],
    ["locate-shows-representative", "cmd/netpol/tcp.mbt", "TCP \\{q.port}", "TCP \\{span.representative.query.port}"],
  ]],
  ["cmd/netpol/locate_wbtest.mbt", "TCP locate rejects missing or ambiguous coverage", / FAILED: nonunique location/, [
    ["locate-last-match", "cmd/netpol/tcp.mbt", "guard found is None", "guard true"],
  ]],
  ["cmd/netpol/locate_wbtest.mbt", "TCP locate budgets all six lines and cannot fall back to summary", / FAILED: locate budget or silent fallback/, [
    ["locate-extra-byte", "cmd/netpol/tcp.mbt", "let mut remaining = limit", "let mut remaining = if mode is Locate(_) { limit + 1 } else { limit }"],
  ]],
  ["cmd/netpol/tcp_wbtest.mbt", "TCP summary is an explicit trailing option for compare-all only", / FAILED: summary argument precedence/, [
    ["summary-extra-arguments", "cmd/netpol/main.mbt", '["--summary-only"] => Summary', '["--summary-only", ..] => Summary'],
    ["summary-mixed-modes", "cmd/netpol/main.mbt", '!params.contains("--summary-only")', 'true'],
  ]],
  ["cmd/netpol/tcp_wbtest.mbt", "TCP summary counts every point and omits every merged interval", / FAILED: (summary fields or omitted intervals|default must keep details)/, [
    ["summary-by-default", "cmd/netpol/main.mbt", "[] => Full", "[] => Summary"],
    ["summary-leaks-details", "cmd/netpol/tcp.mbt", "Summary => ()", 'Summary => line(describe_range(report.ranges[0]))'],
    ["summary-omits-representatives", "cmd/netpol/tcp.mbt", "omitted_ranges=\\{ranges}", "omitted_ranges=\\{report.representatives}"],
    ["summary-counts-all-evidence", "cmd/netpol/tcp.mbt", "evidence_only=\\{report.evidence_only}", "evidence_only=\\{report.ingress.evidence_changed}"],
  ]],
  ["cmd/netpol/tcp_wbtest.mbt", "TCP summary reserves its own bytes including the last newline", / FAILED: output budget or silent fallback/, [
    ["summary-extra-byte", "cmd/netpol/tcp.mbt", "let mut remaining = limit", "let mut remaining = if mode is Summary { limit + 1 } else { limit }"],
  ]],
  ["manifest/green_tcp_test.mbt", "all TCP: green distinguishes local, west and split at every port", / FAILED: wrong green comparison: local pair 0->3 at 1, port 1/, [
    // Wrong reasons outside 443 preserve every final permission and interval boundary.
    ["skip-peer-on-port-miss", "tcp_plan.mbt", "j, peers[j], port_ok", "j, port_ok && peers[j], port_ok"],
  ]],
  ["tcp_limits_wbtest.mbt", "TCP scale: isolate representative and evidence budgets by adding one port", / FAILED: expected tcp\.(queries after port 33333|evidence after port 57142)/, [
    ["allow-first-query-overflow", "tcp_comparison.mbt", "pairs * segments.to_int64() <= 200000L", "pairs * segments.to_int64() <= 200004L"],
    ["allow-one-extra-entry", "tcp_plan.mbt", "400000L - budget.evidence", "400001L - budget.evidence"],
  ]],
  ["tcp_limits_wbtest.mbt", "TCP endpoints, duplicate, adjacent and one-version ports, reversed order", / FAILED: (port union|merge evidence|equal totals|isolation weight)/, [
    ["skip-old-ports", "tcp_plan.mbt", "[before, after]", "[after, after]"],
    ["skip-new-ports", "tcp_plan.mbt", "[before, after]", "[before, before]"],
    ["merge-ignore-before", "tcp_comparison.mbt", "previous.representative.before == old &&", ""],
    ["merge-ignore-after", "tcp_comparison.mbt", "previous.representative.after == fresh", "true"],
    ["totals-equal", "tcp_comparison.mbt", "self.access.unchanged == self.total", "self.access.before_allowed == self.access.after_allowed"],
    ["unweighted-isolation", "tcp_comparison.mbt", "if change.isolation_changed { n }", "if change.isolation_changed { 1L }"],
  ]],
  ["tcp_limits_wbtest.mbt", "TCP query and evidence ceilings include equality before coalescing", / FAILED: (evidence cap|query cap)/, [
    ["allow-extra-queries", "tcp_comparison.mbt", "pairs * segments.to_int64() <= 200000L", "pairs * segments.to_int64() <= 200020L"],
    ["ignore-evidence-cap", "tcp_plan.mbt", "400000L - budget.evidence", "400000L"],
  ]],
  ["tcp_limits_wbtest.mbt", "TCP output limit includes unchanged ranges and never returns a prefix", / FAILED: range cap/, [
    ["allow-one-extra-range", "tcp_comparison.mbt", "ranges.length() < MAX_TCP_RANGES", "ranges.length() < MAX_TCP_RANGES + 1"],
    ["allow-extra-ranges", "tcp_comparison.mbt", "ranges.length() < MAX_TCP_RANGES", "ranges.length() < MAX_TCP_RANGES + 2"],
  ]],
  ["comparison_test.mbt", "comparison independent two-sided permission and isolation table", / FAILED: states=\d+,\d+/, [
    ["reverse-access", "comparison.mbt", "permission_change(old.allowed(), fresh.allowed())", "permission_change(fresh.allowed(), old.allowed())"],
    ["reuse-before", "comparison.mbt", "right.decide(query, path)", "left.decide(query, path)"],
    ["hide-isolation", "comparison.mbt", "before.isolated() != after.isolated()", "false"],
    ["only-final", "comparison.mbt", "side_change(old.ingress, fresh.ingress)", "side_change(old.egress, fresh.egress)"],
  ]],
  ["comparison_test.mbt", "comparison rejects changes outside the query even for empty batches", validationFailure, [
    ["ignore-pod-labels", "comparison.mbt", "old == right[namespace_name].pods[name]", "old == old"],
    ["ignore-namespace-labels", "comparison.mbt", "old.labels == right[ns.name].labels", "old.labels == old.labels"],
  ]],
  ["manifest/comparison_test.mbt", "compare separates permission, isolation, evidence and opposite side changes", / FAILED: miss reasons/, [
    ["ignore-misses", "comparison.mbt", "evidence_changed: before != after", "evidence_changed: before.allowed() != after.allowed()"],
  ]],
  ["m2_model_test.mbt", "M2 finite model: all policy subsets in forward and reverse order", / FAILED: mask=\d+, reversed=/, model],
  ["cluster_test.mbt", "invalid requirements always checked even on unused peer of unused policy", validationFailure, requirements],
  ["cluster_test.mbt", "scope errors, unselected invalid peers and last query failure", validationFailure, peers],
  ["cluster_test.mbt", "peer intersection, list union, implicit namespace and both isolated sides", / FAILED: namespace identity label/, [
    ["missing-name-label", "cluster_validation.mbt", "copy[NS_NAME] = ns.name", "ignore(copy)"],
  ]],
  ["m2_expressions_test.mbt", "M2 expression truth sets in subjects, peer namespaces and peer Pods", / FAILED: sets=/, [
    ["first-in", "cluster_policy.mbt", "(In, Some(value)) => req.values.contains(value)", "(In, Some(value)) => req.values[0] == value"],
    ["first-notin", "cluster_policy.mbt", "!req.values.contains(value)", "req.values[0] != value"],
  ]],
  ["matrix_limits_wbtest.mbt", "matrix binds three Pods to the six source-major decisions", / FAILED: matrix destination/, [
    ["matrix-diagonal", "cluster_policy.mbt", "if j < i { j } else { j + 1 }", "j"],
  ]],
  ["manifest/audit_test.mbt", "empty YAML documents preserve raw document numbers and later isolation", validationFailure, [
    ["skip-explicit-null", "manifest/parse.mbt", "if doc is BadValue", "if doc is (BadValue | Null)"],
  ]],
  ["manifest/audit_test.mbt", "bare empty fields cannot silently become wildcard rules", validationFailure, [
    ["bare-field-wildcard", "manifest/yaml.mbt", "self.stack.copy(), BadValue", "self.stack.copy(), Null"],
  ]],
  ["manifest/audit_test.mbt", "ambiguous field names stop evaluation, label keys remain case sensitive", validationFailure, [
    ["ignore-case-collision", "manifest/parse.mbt", "if folded == name.to_lower()", "if folded == name && name == key"],
  ]],
  ["manifest/audit_test.mbt", "an explicit null peer selector must not widen a Pod-only grant", / FAILED: null peer scope/, [
    ["null-namespace-wildcard", "manifest/rules.mbt", 'namespace_selector: optional("namespaceSelector")',
      'namespace_selector: if fields.get("namespaceSelector") is Some(Null) { Some(@policy.LabelSelector::new()) } else { optional("namespaceSelector") }'],
  ]],
  ["manifest/audit_test.mbt", "both profiles validate metadata even when labels do not select anything", validationFailure, [
    ["skip-policy-labels", "manifest/parse.mbt", "ignore(known_labels())", "()"],
  ]],
  ["manifest/audit_test.mbt", "cluster-scoped Namespace metadata is checked before legacy projection", validationFailure, [
    ["skip-legacy-namespace", "manifest/parse.mbt", 'if meta.contains("namespace")', 'if !legacy && meta.contains("namespace")'],
  ]],
  ["manifest/audit_test.mbt", "bare extensions are invalid before unsupported checks in both profiles", / FAILED: doc\[4\]\.spec\.ingress\[0\]\.ports\[0\]\.endPort/, [
    ["bare-extension", "manifest/rules.mbt", "Some(BadValue) =>", 'Some(BadValue) if key != "endPort" =>'],
  ]],
  ["cluster_test.mbt", "query syntax precedes lookup of either endpoint", / FAILED: query syntax: destination.namespace/, [
    ["lookup-before-syntax", "cluster_policy.mbt", "destination.validate(dst_path)\n  let src = self.endpoint(source, src_path)",
      "let src = self.endpoint(source, src_path)\n  destination.validate(dst_path)"],
  ]],
  ["manifest/manifest_test.mbt", "ambiguous leading zero scalars cannot change a selector or port", / FAILED: 0x\+1/, [
    ["nested-numeric-prefix", "manifest/yaml.mbt", "prefix is ('x' | 'o')", "prefix == 'o'"],
  ]],
];

const root = fileURLToPath(new URL("../../", import.meta.url));
const parent = resolve(tmpdir());
const dir = mkdtempSync(join(parent, "moon-netpol-mutations-"));
const targets = ["wasm", "js"];

function moon(args, status = 0) {
  const result = spawnSync("moon", args, { cwd: dir, encoding: "utf8", timeout: 120000 });
  if (result.error) throw result.error;
  assert.equal(result.status, status, [args.join(" "), result.signal, result.stdout, result.stderr].join("\n"));
  return result.stdout.trim();
}

function prepare() {
  // Include untracked source files, never inherit a workspace or a local build.
  copyFileSync(join(root, "moon.mod"), join(dir, "moon.mod"));
  for (const pkg of [".", "internal/syntax", "manifest", "fixtures", "cmd/netpol"]) {
    mkdirSync(join(dir, pkg), { recursive: true });
    for (const file of readdirSync(join(root, pkg))) {
      if (file === "moon.pkg" || file.endsWith(".mbt") || file.endsWith(".yaml")) {
        copyFileSync(join(root, pkg, file), join(dir, pkg, file));
      }
    }
  }
  const tree = JSON.parse(moon(["tree", "--json"]));
  assert.equal(tree.status, "success");
  assert.equal(tree.modules[tree.root].name, "Dieci-Faust/moon_netpol");
  for (const [index, mod] of tree.modules.entries()) {
    assert.equal(mod.workspace_member, false, mod.name);
    if (index !== tree.root) assert.equal(mod.source.kind, "registry", mod.name);
  }
  moon(["check", "--deny-warn"]);
}

function test(file, name, pattern) {
  for (const target of targets) {
    const args = ["test", file, "--filter", name, "--target", target, "--frozen", "--test-failure-json"];
    if (!pattern) {
      assert.equal(moon([...args, "--deny-warn"]), "Total tests: 1, passed: 1, failed: 0.");
      continue;
    }
    // A build error, timeout, skipped test or unrelated failure never counts.
    const lines = moon(args, 2).split(/\r?\n/);
    assert.equal(lines.length, 2, lines.join("\n"));
    assert.equal(lines[1], "Total tests: 1, passed: 0, failed: 1.");
    const failure = JSON.parse(lines[0]);
    assert.equal(failure.filename, basename(file));
    assert.equal(failure.test_name, name);
    assert.match(failure.message, pattern);
  }
}

try {
  prepare();
  const seen = new Set();
  for (const [file, name, pattern, mutations] of groups) {
    test(file, name);
    for (const [id, sourceFile, before, after] of mutations) {
      assert.ok(!seen.has(id), id);
      const path = join(dir, sourceFile);
      const source = readFileSync(path, "utf8");
      assert.equal(source.split(before).length, 2, id + " must match exactly once");
      try {
        writeFileSync(path, source.replace(before, after));
        test(file, name, pattern);
        seen.add(id);
        console.log(id, "detected on wasm and js");
      } finally {
        writeFileSync(path, source);
      }
    }
    test(file, name);
  }
  assert.equal(seen.size, 72);
  console.log("72/72 mutations detected on each target, clean baselines restored");
} finally {
  assert.equal(dirname(resolve(dir)), parent);
  assert.match(basename(dir), /^moon-netpol-mutations-[A-Za-z0-9]{6}$/);
  rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
}
