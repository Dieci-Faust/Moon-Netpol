// Run from the module root after resolving dependencies. Each side sees the same file.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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
function run(command, args, checkDiagnostics = false) {
  const result = spawnSync(command, args, {
    encoding: "utf8", timeout: 30000, env: { ...process.env, KUBECONFIG: join(dir, "absent") },
  });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, `${command}: ${result.stderr || result.stdout || result.signal}`);
  if (checkDiagnostics) assert.equal(result.stderr.trim(), "");
  const output = result.stdout.trimEnd();
  assert.doesNotMatch(output, /[\r\n]/);
  return output;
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
      const [srcNS, srcName] = src.includes("/") ? src.split("/") : ["demo", src];
      const [dstNS, dstName] = dst.includes("/") ? dst.split("/") : ["demo", dst];
      for (const port of ["443", "80"]) {
        const query = `${src} -> ${dst} TCP ${port}`;
        const want = row[index++] === "A";
        const output = run("moon", ["run", "cmd/netpol", "--target", "js", "--release",
          "--frozen", "--", input, "--complete", src, dst, port]);
        assert.equal(output.split(" | ")[0], query + (want ? " ALLOW" : " DENY"), scenario);
        if (!localOnly) {
          // v1.4.4 --fail returns before inserting Pods even on an empty error list.
          // Leave diagnostics enabled and reject any reference stderr instead.
          const result = run(reference, ["eval", "--dirpath", dir,
            "--source-namespace", srcNS, "-s", srcName, "--destination-namespace", dstNS,
            "-d", dstName, "--protocol", "tcp", "-p", port], true);
          assert.equal(result, `${srcNS}/${srcName} => ${dstNS}/${dstName} over tcp/${port}: ${want}`, scenario);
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
} finally {
  rmSync(dir, { recursive: true, force: true });
}
