"""Run from the source root after building the selected release backends."""
import argparse
import subprocess
from itertools import permutations
from pathlib import Path
from tempfile import TemporaryDirectory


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


def restricted(ports):
    return "  - ports:\n" + "".join(f"    - {{port: {p}}}\n" for p in ports)


# Closed-form oracle for the scale fixtures only. Originally every port is
# allowed. Only ingress can change, and only by losing access or changing proof.
def summary(pairs, reps, units, ranges, lost=0, isolation=0, only=0):
    total = pairs * 65535
    # The even-port fixture introduces isolation on both destinations.
    # All other fixtures keep the original isolation state everywhere.
    assert isolation in (0, total)
    changed = total if isolation else lost + only

    def counts(n):
        return (f"before_allowed={total} before_denied=0 after_allowed={total-n} after_denied={n} "
                f"gained=0 lost={n} unchanged={total-n}")

    return [
        f"TCP 1..65535 pairs={pairs} covered={total} representatives={reps} evidence_units={units} "
        f"ranges={ranges} same_access={str(lost == 0).lower()} evidence_only={only}",
        f"final {counts(lost)}",
        f"egress {counts(0)} isolation_changed=0 evidence_changed=0",
        f"ingress {counts(lost)} isolation_changed={isolation} evidence_changed={changed}",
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


def check_scale(case, complete, refuse):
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
        complete(old, case("new", new), expected, f"n={n} m={m} k={k}")
        refuse(old, case("plus", new + f"    - {{port: {k+1}}}\n"), limit)

    # The API accepts 40,000 records but the report already exceeds 4 MiB.
    # One final singleton makes the API itself stop at tcp.ranges.
    pop = manifest(2, labelled=True)
    old = case("old", pop)
    full = pop + gate("gate", "p1", restricted(range(2, 40000, 2)))
    refuse(old, case("new", full), "output")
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
    complete(old, exact, expected, "exact 4 MiB")
    refuse(old, case("plus", forward + gate(reverse + "y", "p0", "  - {}\n")), "output")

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
        if reserved <= 4194304:
            complete(path, path, expected, f"n={n} added={sum(suffixes)}")
        else:
            refuse(path, path, "output")


def verify(command, work):
    def run(before, after, code=0, label=None):
        proc = subprocess.run([*command, before, "--complete", "--compare-all", after],
                              capture_output=True, timeout=90)
        if proc.returncode != code or proc.stderr:
            raise RuntimeError((command, before, after, proc.returncode, proc.stderr, proc.stdout[:200]))
        raw = proc.stdout
        rows = raw.decode("utf-8").splitlines()
        # Verify the terminal newline too. Never hide partial lines or mixed endings.
        newline = "\r\n" if b"\r\n" in raw else "\n"
        assert raw == (newline.join(rows) + newline).encode()
        if label:
            reserved = sum(len(row.encode()) + 2 for row in rows)
            print(f"{label}: {rows[0]} lines={len(rows)} raw={len(raw)} crlf={reserved}")
        return rows

    def complete(before, after, expected, label):
        rows = run(before, after, label=label)
        assert len(rows) == len(expected), (label, len(rows), len(expected))
        for i, (actual, wanted) in enumerate(zip(rows, expected), 1):
            assert actual == wanted, (label, i, actual, wanted)

    def refuse(before, after, limit):
        reasons = {
            "queries": "more than 200000 representative queries",
            "evidence": "more than 400000 policy and rule entries",
            "ranges": "more than 40000 evidence ranges",
            "output": "TCP comparison exceeds output byte limit (4194304)",
        }
        message, = run(before, after, 3)
        assert message == f"UNSUPPORTED tcp.{limit}: {reasons[limit]}", message

    def case(name, contents):
        path = work / (name + ".yaml")
        path.write_text(contents, encoding="utf-8")
        return path

    base = Path("fixtures/cross.yaml")
    original = base.read_text(encoding="utf-8")
    plus = case("extra-port", original + "    - protocol: TCP\n      port: 80\n")
    for target, same, size, gained, lost, ingress in [
        ("fixtures/cross-west.yaml", "false", 22, 1, 1, 1),
        ("fixtures/cross-split.yaml", "false", 22, 2, 0, 2),
        (plus, "true", 28, 0, 0, 1),
    ]:
        rows = run(base, target)
        assert len(rows) == 4 + size
        assert rows[0].startswith("TCP 1..65535 pairs=12 covered=786420 ")
        assert f" ranges={size} same_access={same} " in rows[0]
        assert rows[1].endswith(f" gained={gained} lost={lost} unchanged={786420-gained-lost}")
        assert f" gained={ingress} lost={lost} " in rows[3]
        assert sum(" | access=GAINED |" in r for r in rows) == gained
        assert sum(" | access=LOST |" in r for r in rows) == lost

    for at, n, policies in [("queries", 448, 0), ("evidence", 100, 41),
                            ("ranges", 201, 0), ("output", 110, 0)]:
        before = case("old", manifest(n))
        after = case("new", manifest(n, policies))
        refuse(before, after, at)

    check_scale(case, complete, refuse)

    for text, code, prefix in [
        (original.replace("zone: east", "zone: north", 1), 3, "UNSUPPORTED after.doc[1].metadata.labels"),
        (original.replace("  labels: {role: api}", "", 1), 4, "INCOMPLETE after.doc[4].metadata.labels"),
        (original.replace("port: 443", "port: http"), 3, "UNSUPPORTED after.doc[7]"),
        (original + "---\nnull\n", 2, "INVALID after.doc[9]"),
    ]:
        message, = run(base, case("invalid", text), code)
        assert message.startswith(prefix) and "same_access" not in message, message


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
            verify(command, Path(directory))
        print(f"{target}: 11 full comparisons, 14 budget refusals and 4 snapshot errors passed")
