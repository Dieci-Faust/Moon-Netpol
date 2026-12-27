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

// Different inputs can have identical verdicts, e.g. original and http.
const variants = new Set(scenarios.map(([, policies]) => policies.join("---\n")));
assert.equal(variants.size, scenarios.length);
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

let allowed = 0, count = 0;
try {
  for (const [scenario, policies, expected] of scenarios) {
    writeFileSync(input, [...docs.slice(0, 4), ...policies].join("---\n"));
    const row = expected.replaceAll(" ", "");
    assert.match(row, /^[AD]{12}$/);
    let index = 0;
    for (const [src, dst] of pairs) {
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
            "--source-namespace", "demo", "-s", src, "--destination-namespace", "demo",
            "-d", dst, "--protocol", "tcp", "-p", port], true);
          assert.equal(result, `demo/${src} => demo/${dst} over tcp/${port}: ${want}`, scenario);
        }
        count++;
        if (want) allowed++;
      }
    }
    console.log(scenario, expected, "OK");
  }
  assert.equal(count, 72);
  assert.equal(allowed, 47);
  console.log(localOnly ? "Moon-Netpol only" : "Moon-Netpol + netpol-analyzer",
    `matched ${count} cases (${allowed} ALLOW, ${count - allowed} DENY)`);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
