"""Run from the source root after building the selected release backends."""
import argparse
import subprocess
from collections import Counter
from itertools import permutations
from pathlib import Path
from tempfile import TemporaryDirectory


FLAG = "--summary-only"


def manifest(count, policies=0, *, suffixes=(), labelled=False):
    documents = ["apiVersion: v1\nkind: Namespace\nmetadata: {name: demo, labels: {}}"]
    for i in range(count):
        name = f"p{i}" + ("z" * suffixes[i] if i < len(suffixes) else "")
        labels = f"{{id: p{i}}}" if labelled else "{}"
        documents.append("apiVersion: v1\nkind: Pod\n"
                         f"metadata: {{namespace: demo, name: {name}, labels: {labels}}}")
    documents.extend(
        "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n"
        f"metadata: {{namespace: demo, name: g{i}}}\n"
        "spec: {podSelector: {}, policyTypes: [Ingress], ingress: []}"
        for i in range(policies)
    )
    return "\n---\n".join(documents) + "\n"


def gate(name, pod, rules):
    return ("---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n"
            f"metadata: {{namespace: demo, name: {name}}}\nspec:\n"
            f"  podSelector: {{matchLabels: {{id: {pod}}}}}\n"
            "  policyTypes: [Ingress]\n  ingress:\n" + rules)


def all_egress(n, name, rules):
    return (manifest(n) + "---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n"
            f"metadata: {{namespace: demo, name: {name}}}\n"
            f"spec: {{podSelector: {{}}, policyTypes: [Egress], egress: {rules}}}\n")


def restricted(ports):
    return "  - ports:\n" + "".join(f"    - {{port: {p}}}\n" for p in ports)


# Closed-form oracle. In these fixtures only one side changes. At added port
# 80 one new ingress grant is masked by egress. The other two changes there
# are evidence only. In fixtures introducing isolation, exactly the newly
# isolated points change evidence (including points that still allow access).
def summary(pairs, reps, units, ranges, *, gained=0, lost=0, isolation=0, only=0,
            before=None, side=None, masked=0, egress=False):
    total = pairs * 65535
    before = total if before is None else before
    side = total if side is None else side
    changed = isolation or (gained + masked + lost + only)

    def counts(old, gain, loss):
        new = old + gain - loss
        return (f"before_allowed={old} before_denied={total-old} after_allowed={new} after_denied={total-new} "
                f"gained={gain} lost={loss} unchanged={total-gain-loss}")

    fixed = f"{counts(side, 0, 0)} isolation_changed=0 evidence_changed=0"
    delta = f"{counts(side, gained + masked, lost)} isolation_changed={isolation} evidence_changed={changed}"
    return [
        f"TCP 1..65535 pairs={pairs} covered={total} representatives={reps} evidence_units={units} "
        f"ranges={ranges} same_access={str(gained == lost == 0).lower()} evidence_only={only}",
        f"final {counts(before, gained, lost)}",
        f"egress {delta if egress else fixed}",
        f"ingress {fixed if egress else delta}",
    ]


def interval(src, dst, lo=1, hi=65535, old="", new="", denied=False):
    change = "LOST" if denied else "UNCHANGED"
    isolation = bool(old) != bool(new)
    only = old != new and not isolation and not denied

    def decision(evidence, verdict):
        return (f"{verdict} | egress ALLOW isolated=false selected=[] | "
                f"ingress {verdict} isolated={str(bool(evidence)).lower()} selected=[{evidence}]")

    return (f"ports={lo}..{hi} | demo/{src} -> demo/{dst} TCP {lo} | access={change} | "
            "egress=UNCHANGED isolation_changed=false evidence_changed=false | "
            f"ingress={change} isolation_changed={str(isolation).lower()} evidence_changed={str(old != new).lower()} | "
            f"evidence_only={str(only).lower()} | before {decision(old, 'ALLOW')} | "
            f"after {decision(new, 'DENY' if denied else 'ALLOW')}")


def check_scale(case, report, refuse):
    # Same small populations as tcp_limits_wbtest.mbt, through YAML and the CLI.
    for n, m, k, limit in [(5, 1, 9999, "queries"), (3, 1, 33332, "queries"),
                            (2, 5, 49999, "evidence"), (2, 4, 57141, "evidence")]:
        pop = manifest(n, labelled=True)
        old = case("old", pop + gate("gate", "p1", "  - {}\n" * m))
        new = pop + gate("gate", "p1", restricted(range(1, k + 1)))
        pairs = n * (n - 1)
        uses = (n - 1) * (k + 1)
        expected = summary(pairs, n * uses, (m + 3) * uses, pairs + n - 1,
                           lost=(65535 - k) * (n - 1), only=k * (n - 1) if m > 1 else 0)
        gate_id = f"demo/gate@doc[{n+2}].spec.ingress matched="
        previous = gate_id + "[" + ",".join(map(str, range(m))) + "]"
        for a, b in permutations([f"p{i}" for i in range(n)], 2):
            if b == "p1":
                expected.append(interval(a, b, 1, k, previous, gate_id + "[0]"))
                expected.append(interval(a, b, k + 1, 65535, previous, gate_id + "[] missed=[0:port]", True))
            else:
                expected.append(interval(a, b))
        report(old, case("new", new), expected, f"n={n} m={m} k={k}")
        refuse(old, case("plus", new + f"    - {{port: {k+1}}}\n"), limit)

    # The API accepts 40,000 records but the report already exceeds 4 MiB.
    # One final singleton makes the API itself stop at tcp.ranges.
    pop = manifest(2, labelled=True)
    old = case("old", pop)
    full = pop + gate("gate", "p1", restricted(range(2, 40000, 2)))
    report(old, case("new", full), summary(2, 79998, 79998, 40000, lost=65535-19999, isolation=65535),
           "40000 ranges", overflow=True)
    refuse(old, case("plus", full + "    - {port: 65535}\n"), "ranges")

    # Even ports 2..8520 match. The reverse policy appears only on the
    # very last line, so increasing its name by one costs exactly one byte.
    name = "x" * 36
    forward = pop + gate(name, "p1", restricted(range(2, 8521, 2)))
    reverse = "y" * 9
    expected = summary(2, 17042, 34084, 8522, lost=61275, isolation=131070)
    for p in range(1, 8522):
        deny = p % 2 == 1
        detail = "[] missed=[0:port]" if deny else "[0]"
        evidence = f"demo/{name}@doc[4].spec.ingress matched={detail}"
        expected.append(interval("p0", "p1", p, 65535 if p == 8521 else p, new=evidence, denied=deny))
    expected.append(interval("p1", "p0", new=f"demo/{reverse}@doc[5].spec.ingress matched=[0]"))
    assert sum(len(line.encode()) + 2 for line in expected) == 4194304
    exact = case("exact", forward + gate(reverse, "p0", "  - {}\n"))
    report(old, exact, expected, "exact 4 MiB")
    longer = reverse + "y"
    expected[-1] = interval("p1", "p0", new=f"demo/{longer}@doc[5].spec.ingress matched=[0]")
    assert sum(len(line.encode()) + 2 for line in expected) == 4194305
    report(old, case("plus", forward + gate(longer, "p0", "  - {}\n")), expected, "4 MiB + 1", overflow=True)

    # Each extra character occurs once at each end of n-1 pairs.
    for n, suffixes, reserved in [
        (93, [37] * 17 + [36] * 76, 4194304),
        (93, [37] * 18 + [36] * 75, 4194488),
        (100, [], 4136796),
        (100, [49] * 5 + [45], 4194216),
        (100, [49] * 5 + [46], 4194414),
        (101, [], 4220579),
    ]:
        path = case("names", manifest(n, suffixes=suffixes))
        pairs = n * (n - 1)
        names = [f"p{i}" + "z" * size for i, size in enumerate(suffixes + [0] * (n - len(suffixes)))]
        expected = summary(pairs, pairs, 0, pairs)
        expected.extend(interval(a, b) for a, b in permutations(names, 2))
        assert sum(len(line.encode()) + 2 for line in expected) == reserved
        report(path, path, expected, f"n={n} added={sum(suffixes)}", overflow=reserved > 4194304)


def verify(command, work):
    checks = Counter()

    def run(*args, code=0, label=None):
        proc = subprocess.run([*command, *args], capture_output=True, timeout=90)
        if proc.returncode != code or proc.stderr:
            raise RuntimeError((command, args, proc.returncode, proc.stderr, proc.stdout[:200]))
        raw = proc.stdout
        rows = raw.decode("utf-8").splitlines()
        # Verify the terminal newline too. Never hide partial lines or mixed endings.
        newline = "\r\n" if b"\r\n" in raw else "\n"
        assert raw == (newline.join(rows) + newline).encode()
        reserved = sum(len(row.encode()) + 2 for row in rows)
        assert reserved <= 4194304
        if label:
            print(f"{label}: {rows[0]} lines={len(rows)} raw={len(raw)} crlf={reserved}")
        return rows

    def report(before, after, expected, label, *, overflow=False):
        args = [before, "--complete", "--compare-all", after]
        # Use only the independent oracle when constructing the expected four
        # lines. A full report may not exist at all for this input.
        size = int(expected[0].split(" ranges=")[1].split()[0])
        rows = []
        if overflow:
            message, = run(*args, code=3)
            assert message == "UNSUPPORTED tcp.output: TCP comparison exceeds output byte limit (4194304)", message
            checks["output refusals"] += 1
        else:
            rows = run(*args, label=label)
            assert len(rows) == 4 + size, (label, len(rows), size)
            assert len(expected) in (4, len(rows))
            for i, (actual, wanted) in enumerate(zip(rows, expected), 1):
                assert actual == wanted, (label, i, actual, wanted)
            checks["full reports"] += 1
        wanted = expected[:4]
        wanted[0] += f" mode=summary-only details=omitted omitted_ranges={size}"
        actual = run(*args, FLAG, label=label + " summary")
        assert actual == wanted, (label, actual[:4], wanted)
        checks["summaries"] += 1
        return rows

    def refuse(before, after, limit):
        reasons = {
            "queries": "more than 200000 representative queries",
            "evidence": "more than 400000 policy and rule entries",
            "ranges": "more than 40000 evidence ranges",
        }
        for flags in ([], [FLAG]):
            message, = run(before, "--complete", "--compare-all", after, *flags, code=3)
            assert message == f"UNSUPPORTED tcp.{limit}: {reasons[limit]}", message
            checks["computation refusals"] += 1

    def case(name, contents):
        path = work / (name + ".yaml")
        path.write_text(contents, encoding="utf-8")
        return path

    base = Path("fixtures/cross.yaml")
    original = base.read_text(encoding="utf-8")
    prefix = [base, "--complete", "--compare-all"]
    for args in [
        [*prefix, FLAG], [*prefix, FLAG, base], [*prefix, base, FLAG, FLAG],
        [*prefix, base, "--summary"], [*prefix, base, FLAG, "443"],
        [base, "--complete", FLAG, "--compare-all", base],
        [base, "--complete", "--matrix", "443", FLAG],
        [base, "--complete", "--batch", "red/p", "blue/q", "443", FLAG],
        [base, "--complete", "--compare", base, "red/p", "blue/q", "443", FLAG],
    ]:
        message, = run(*args, code=2)
        assert message.startswith("INVALID arguments:"), (args, message)
        checks["argument errors"] += 1

    green = """---
apiVersion: v1
kind: Namespace
metadata: {name: green, labels: {zone: west}}
---
apiVersion: v1
kind: Pod
metadata: {namespace: green, name: p, labels: {role: client}}
"""
    five = case("five", original + green)
    invalid = case("invalid", original + "---\nnull\n")
    bad_encoding = work / "bad-encoding.yaml"
    bad_encoding.write_bytes(b"\xff")
    single = case("single", manifest(1))
    incomplete = case("unused", manifest(1) + "---\napiVersion: v1\nkind: Namespace\nmetadata: {name: unused}\n")
    for args, code, location in [
        ([base, "--compare-all", base], 4, "INCOMPLETE before.snapshot"),
        ([bad_encoding, "--complete", "--compare-all", base], 2, f"INVALID before.{bad_encoding}: expected UTF-8"),
        ([*prefix, bad_encoding], 2, f"INVALID after.{bad_encoding}: expected UTF-8"),
        ([single, "--complete", "--compare-all", incomplete], 4, "INCOMPLETE after.doc[3].metadata.labels"),
        ([invalid, "--complete", "--compare-all", base], 2, "INVALID before.doc[9]"),
        ([*prefix, invalid], 2, "INVALID after.doc[9]"),
        ([*prefix, five], 3, "UNSUPPORTED after.doc[9].metadata.name"),
        ([*prefix, case("labels", original.replace("zone: east", "zone: north", 1))],
         3, "UNSUPPORTED after.doc[1].metadata.labels"),
        ([*prefix, case("missing", original.replace("  labels: {role: api}", "", 1))],
         4, "INCOMPLETE after.doc[4].metadata.labels"),
        ([*prefix, case("named", original.replace("port: 443", "port: http"))],
         3, "UNSUPPORTED after.doc[7]"),
    ]:
        message, = run(*args, code=code)
        assert message.startswith(location) and "same_access" not in message, message
        assert run(*args, FLAG, code=code) == [message], args
        checks["snapshot errors"] += 2

    report(single, single, summary(0, 0, 0, 0), "no ordered pairs")
    # Removing all grants by isolating every source must affect egress.
    report(case("open", manifest(2)), case("deny", all_egress(2, "gate", "[]")),
           summary(2, 2, 2, 2, lost=131070, isolation=131070, egress=True), "isolate egress")
    # Renaming an all-allow egress policy changes only evidence at every
    # point. Each side of the comparison supplies one policy and one rule.
    pairs = 200 * 199
    report(case("first", all_egress(200, "first", "[{}]")), case("last", all_egress(200, "last", "[{}]")),
           summary(pairs, pairs, 4 * pairs, pairs, egress=True, only=2608293000),
           "200 pods, egress evidence only", overflow=True)
    plus = case("extra-port", original + "    - protocol: TCP\n      port: 80\n")
    for target, gained, lost in [
        ("fixtures/cross-west.yaml", 1, 1),
        ("fixtures/cross-split.yaml", 2, 0),
        (plus, 0, 0),
    ]:
        if target == plus:
            expected = summary(12, 60, 120, 28, before=458746, side=589816, masked=1, only=2)
        else:
            expected = summary(12, 36, 72, 22, before=458746, side=589816, gained=gained, lost=lost, only=131068)
        rows = report(base, target, expected, Path(target).stem)
        assert sum(" | access=GAINED |" in r for r in rows) == gained
        assert sum(" | access=LOST |" in r for r in rows) == lost

    # Of the 20 ordered pairs, 7 touch a gate. Each changed source at 443
    # also changes the ingress miss reason on all 65,534 other ports.
    for variant, gain, loss in [("local", 1, 1), ("west", 2, 1), ("split", 2, 0)]:
        text = Path(f"fixtures/cross-{variant}.yaml").read_text(encoding="utf-8")
        expected = summary(20, 60, 96, 34, before=851956, side=1048561,
                           gained=gain, lost=loss, only=(gain + loss) * 65534)
        report(five, case(variant, text + green), expected, "green " + variant)

    for at, n, policies in [("queries", 448, 0), ("evidence", 100, 41), ("ranges", 201, 0)]:
        before = case("old", manifest(n))
        after = case("new", manifest(n, policies))
        refuse(before, after, at)

    large = case("large", manifest(110))
    report(large, large, summary(11990, 11990, 0, 11990), "n=110", overflow=True)
    check_scale(case, report, refuse)
    return checks


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O so all CLI assertions execute")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("targets", nargs="+", choices=("wasm", "js", "native"))
    for target in parser.parse_args().targets:
        folder = Path("_build") / target / "release/build/cmd/netpol"
        if target == "wasm":
            command = ["moonrun", folder / "netpol.wasm"]
        elif target == "js":
            command = ["node", folder / "netpol.js"]
        else:
            command = [folder / ("netpol.exe" if (folder / "netpol.exe").exists() else "netpol")]
        with TemporaryDirectory(dir="_build", prefix="tcp-cli-") as directory:
            checks = verify(command, Path(directory))
        print(f"{target}: " + ", ".join(f"{n} {kind}" for kind, n in checks.items()) + " passed")
