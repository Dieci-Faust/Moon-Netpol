// Run from the module root after resolving dependencies. Each side sees the same file.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

assert.equal(process.argv.length, 3, "Supply the netpolicy binary path or --moon-only");
const reference = process.argv[2];
const localOnly = reference === "--moon-only";
const docs = readFileSync("fixtures/policies.yaml", "utf8").replaceAll("\r\n", "\n").split("---\n");
assert.equal(docs.length, 7);
const [allowWeb, allowBatch, isolate] = docs.slice(4);
assert.match(isolate, /egress: \[\]/);
const outbound = port => isolate.replace("egress: []",
  `egress: [{to: [{podSelector: {matchLabels: {role: api}}}], ports: [{protocol: TCP, port: ${port}}]}]`);
const wildcard = `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {namespace: demo, name: all-to-api}
spec:
  podSelector: {matchLabels: {role: api}}
  policyTypes: [Ingress]
  ingress: [{}]
`;

// Independent hand-written expectations from docs/comparison.md, ports 443 then 80.
const pairs = [["web", "api"], ["batch", "api"], ["api", "web"],
  ["api", "batch"], ["web", "batch"], ["batch", "web"]];
const scenarios = [
  ["original", [allowWeb, allowBatch, isolate],   "AD DD AA AA AA DD"],
  ["swapped",  [allowBatch, allowWeb, isolate],   "AD DD AA AA AA DD"],
  ["removed",  [allowWeb, allowBatch],            "AD AD AA AA AA AA"],
  ["http",     [allowWeb, allowBatch, outbound(80)],  "AD DD AA AA AA DD"],
  ["https",    [allowWeb, allowBatch, outbound(443)], "AD AD AA AA AA DD"],
  ["wildcard", [allowWeb, allowBatch, isolate, wildcard], "AA DD AA AA AA DD"],
];

// docs/m2-oracle.md: the first five pairs can be isolated. The other seven
// are explicitly checked in every scenario to catch cross-namespace leaks.
const cross = readFileSync("fixtures/cross.yaml", "utf8").replaceAll("\r\n", "\n").split("---\n");
assert.equal(cross.length, 8);
const [out, incoming] = cross.slice(6);
const [a, b, c, d] = ["red/p", "red/q", "blue/p", "blue/q"];
const crossPairs = [[a, b], [a, c], [a, d], [b, d], [c, d],
  [b, a], [b, c], [c, a], [c, b], [d, a], [d, b], [d, c]];
assert.equal(new Set(crossPairs.map(pair => pair.join(" "))).size, 12);
const east = "namespaceSelector: {matchLabels: {zone: east}}";
const client = "podSelector: {matchLabels: {role: client}}";
const both = east + "\n      " + client;
assert.ok(incoming.includes(both));
const peer = replacement => incoming.replace(both, replacement);
const allOperators = `${east}
      podSelector:
        matchLabels: {role: client}
        matchExpressions:
        - {key: mark, operator: Exists}
        - {key: mark, operator: In, values: [""]}
        - {key: mark, operator: NotIn, values: [stop]}
        - {key: absent, operator: DoesNotExist}`;
const missingKey = `namespaceSelector: {}
      podSelector:
        matchExpressions:
        - {key: mark, operator: NotIn, values: [stop]}`;
const crossScenarios = [
  ["intersection",  [out, incoming],                       "DD DD AD DD DD"],
  ["reverse",       [incoming, out],                       "DD DD AD DD DD"],
  ["union",         [out, peer(east + "\n    - " + client)], "DD DD AD AD AD"],
  ["pod-only",      [out, peer(client)],                   "DD DD DD DD AD"],
  ["any-namespace", [out, peer("namespaceSelector: {}")],   "DD DD AD AD AD"],
  ["expressions",   [out, peer(allOperators)],             "DD DD AD DD DD"],
  ["missing-key",   [out, peer(missingKey)],               "DD DD AD AD DD"],
  ["split-ports",   [out.replace("port: 443", "port: 80"), incoming], "DD DD DD DD DD"],
].map(([name, policies, expected]) => [name, policies, expected + " AA AA AA AA AA AA AA"]);

const dir = mkdtempSync(join(tmpdir(), "moon-netpol-"));
const input = join(dir, "policies.yaml");
function run(command, args, checkDiagnostics = false, multiline = false) {
  const result = spawnSync(command, args, {
    encoding: "utf8", timeout: 30000, env: { ...process.env, KUBECONFIG: join(dir, "absent") },
  });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, `${command}: ${result.stderr || result.stdout || result.signal}`);
  if (checkDiagnostics) assert.equal(result.stderr.trim(), "");
  const output = result.stdout.trimEnd();
  if (!multiline) assert.doesNotMatch(output, /[\r\n]/);
  return output;
}

// v1.4.4 --fail returns before inserting Pods even on an empty error list.
// Leave diagnostics enabled and reject any reference stderr instead.
function checkEval(folder, src, dst, port, want, scenario) {
  const [srcNS, srcName] = src.includes("/") ? src.split("/") : ["demo", src];
  const [dstNS, dstName] = dst.includes("/") ? dst.split("/") : ["demo", dst];
  const result = run(reference, ["eval", "--dirpath", folder,
    "--source-namespace", srcNS, "-s", srcName, "--destination-namespace", dstNS,
    "-d", dstName, "--protocol", "tcp", "-p", port], true);
  assert.equal(result, `${srcNS}/${srcName} => ${dstNS}/${dstName} over tcp/${port}: ${want}`, scenario);
}

// Run only after the single-file cases. Each version has a directory of its own.
// The hand-written lists in docs/m2-6-2.md name the allowed sources to D on 443.
// On 80 even the wider ingress rule is blocked by A's egress. Elsewhere only A
// is restricted, and its only possible destination is D.
function compareVersions() {
  const original = cross.join("---\n");
  function fixture(name, expected) {
    const yaml = readFileSync(`fixtures/cross-${name}.yaml`, "utf8").replaceAll("\r\n", "\n");
    assert.equal(yaml, expected, name);
    return yaml;
  }
  const local = fixture("local", original.replace(both, client));
  const west = fixture("west", original.replace(east, east.replace("east", "west")));
  const split = fixture("split", original.replace(both, east + "\n    - " + client));
  const extraPort = original.trimEnd() + "\n    - protocol: TCP\n      port: 80\n";
  const swapped = [...cross.slice(0, 6), incoming, out].join("---\n");
  const green = `---
apiVersion: v1
kind: Namespace
metadata: {name: green, labels: {zone: west}}
---
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: green, labels: {role: client}}
spec:
  containers:
  - name: fixture
    image: example.invalid/fixture:offline
`;
  const g = "green/p";
  const greenPairs = [...crossPairs, ...[a, b, c, d].flatMap(pod => [[pod, g], [g, pod]])];
  assert.equal(new Set(greenPairs.map(pair => pair.join(" "))).size, 20);

  let checked = 0, changes = 0;
  function suite(base, variants, pairs) {
    const queries = pairs.flatMap(([src, dst]) => ["443", "80"].map(port => [src, dst, port]));
    const versions = [base, ...variants];
    assert.equal(new Set(versions.map(([, yaml]) => yaml)).size, versions.length);
    const [first, ...others] = versions.map(([name, yaml, sources]) => {
      const folder = join(dir, name);
      mkdirSync(folder);
      const path = join(folder, "input.yaml");
      writeFileSync(path, yaml);
      const allowed = queries.map(([src, dst, port]) =>
        dst === d ? port === "443" && sources.includes(src) : src !== a);
      // An empty diff says nothing about either version by itself. Validate
      // each version pointwise once, including for the two empty-diff cases.
      if (!localOnly) {
        for (const [i, [src, dst, port]] of queries.entries()) {
          checkEval(folder, src, dst, port, allowed[i], name);
        }
      }
      return { name, folder, path, allowed };
    });
    for (const other of others) {
      for (const [from, to] of [[first, other], [other, first]]) {
        const scenario = `${from.name} -> ${to.name}`;
        const rows = run("moon", ["run", "cmd/netpol", "--target", "js", "--release", "--frozen",
          "--", from.path, "--complete", "--compare", to.path, ...queries.flat()],
          false, true).split(/\r?\n/);
        assert.equal(rows.length, queries.length, scenario);
        const csv = [];
        for (const [i, [src, dst, port]] of queries.entries()) {
          const before = from.allowed[i], after = to.allowed[i];
          const expected = before === after ? "UNCHANGED" : after ? "GAINED" : "LOST";
          const fields = rows[i].split(" | ");
          assert.equal(fields[0], `${src} -> ${dst} TCP ${port}`, scenario);
          assert.equal(fields[1], "access=" + expected, scenario);
          assert.equal(fields[5], before ? "before ALLOW" : "before DENY", scenario);
          assert.equal(fields[8], after ? "after ALLOW" : "after DENY", scenario);
          if (before !== after) {
            const pair = `${src}[Pod],${dst}[Pod]`;
            csv.push(after ? `added,${pair},No Connections,TCP ${port},`
              : `removed,${pair},TCP ${port},No Connections,`);
          }
        }
        if (!localOnly) {
          const diff = run(reference, ["diff", "--dir1", from.folder, "--dir2", to.folder,
            "-o", "csv"], true, true);
          if (csv.length === 0) {
            assert.equal(diff, "", scenario);
          } else {
            const [header, ...actual] = diff.split(/\r?\n/);
            assert.equal(header, "diff-type,source,destination,dir1,dir2,workloads-diff-info");
            assert.deepEqual(actual.sort(), csv.sort(), scenario);
          }
        }
        checked += queries.length;
        changes += csv.length;
        console.log(scenario, queries.length, "queries,", csv.length, "changes OK");
      }
    }
  }

  suite(["original", original, [a]], [
    ["local", local, [c]],
    ["west", west, [c]],
    ["split", split, [a, b, c]],
    ["extra-port", extraPort, [a]],
    ["swapped", swapped, [a]],
  ], crossPairs);
  suite(["green-original", original + green, [a]], [
    ["green-west", west + green, [c, g]],
    ["green-local", local + green, [c]],
  ], greenPairs);
  assert.equal(checked, 400);
  assert.equal(changes, 22);
  console.log(localOnly ? "Moon-Netpol only" : "Moon-Netpol + netpol-analyzer diff",
    `matched ${checked} explicit queries (${changes} changes, ${checked - changes} unchanged)`);
}

function compare(resources, variants, queries, expectedCount, expectedAllowed) {
  // Different inputs can have identical verdicts, e.g. original and http.
  assert.equal(new Set(variants.map(([, policies]) => policies.join("---\n"))).size, variants.length);
  let allowed = 0, count = 0;
  for (const [scenario, policies, expected] of variants) {
    writeFileSync(input, [...resources, ...policies].join("---\n"));
    const row = expected.replaceAll(" ", "");
    assert.equal(row.length, queries.length * 2);
    assert.match(row, /^[AD]+$/);
    let index = 0;
    for (const [src, dst] of queries) {
      for (const port of ["443", "80"]) {
        const query = `${src} -> ${dst} TCP ${port}`;
        const want = row[index++] === "A";
        const output = run("moon", ["run", "cmd/netpol", "--target", "js", "--release",
          "--frozen", "--", input, "--complete", src, dst, port]);
        assert.equal(output.split(" | ")[0], query + (want ? " ALLOW" : " DENY"), scenario);
        if (!localOnly) {
          checkEval(dir, src, dst, port, want, scenario);
        }
        count++;
        if (want) allowed++;
      }
    }
    console.log(scenario, expected, "OK");
  }
  assert.equal(count, expectedCount);
  assert.equal(allowed, expectedAllowed);
  console.log(localOnly ? "Moon-Netpol only" : "Moon-Netpol + netpol-analyzer",
    `matched ${count} cases (${allowed} ALLOW, ${count - allowed} DENY)`);
}

try {
  compare(docs.slice(0, 4), scenarios, pairs, 72, 47);
  compare(cross.slice(0, 6), crossScenarios, crossPairs, 192, 124);
  const resources = cross.slice(0, 6);
  const dated = resources.slice();
  dated[2] = dated[2].replace('mark: ""', 'mark: "", release: 2024-01-01');
  const datedOut = out.replace(client, 'podSelector: {matchLabels: {release: "2024-01-01"}}');
  assert.notEqual(dated[2], resources[2]);
  assert.notEqual(datedOut, out);
  const ingress = value => incoming.slice(0, incoming.indexOf("  ingress:")) + "  ingress: " + value + "\n";
  assert.ok(incoming.includes("  ingress:"));
  const audit = [
    ["empty-docs", [...resources, "", out, incoming, ""], "DD DD AD DD DD"],
    ["null-rules", [...resources, out, ingress("null")], "DD DD DD DD DD"],
    ["null-lists", [...resources, out, ingress("[{from: Null, ports: ~}]")], "DD DD AD AA AA"],
    ["date-label", [...dated, datedOut, incoming], "DD DD AD DD DD"],
  ].map(([name, objects, expected]) => [name, objects, expected + " AA AA AA AA AA AA AA"]);
  compare([], audit, crossPairs, 96, 63);
  const tagged = out.replace("  name: gate", "  name: gate\n  labels: {role: api}");
  const annotated = resources[2].replace("  name: p", '  name: p\n  annotations: {note: "<<"}');
  assert.notEqual(tagged, out);
  assert.notEqual(annotated, resources[2]);
  const strings = [
    ["digit-role", "role: client", "role: 0123abc", 'role: "0123abc"', "DD DD DD DD DD"],
    ["digit-mark", 'mark: ""', "mark: 0_abc", 'mark: "0_abc"', "DD DD AD DD DD"],
  ].map(([name, before, after, condition, expected]) => {
    const objects = resources.slice();
    objects[2] = annotated.replace(before, after);
    const policy = tagged.replace("role: client", condition);
    assert.notEqual(objects[2], annotated);
    assert.notEqual(policy, tagged);
    return [name, [...objects, policy, incoming], expected + " AA AA AA AA AA AA AA"];
  });
  compare([], strings, crossPairs, 48, 29);
  compareVersions();
} finally {
  rmSync(dir, { recursive: true, force: true });
}
