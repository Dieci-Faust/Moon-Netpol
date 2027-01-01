"""Run from the source root after building the selected release backends."""
import argparse
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory


def manifest(count, policies=0):
    documents = ["apiVersion: v1\nkind: Namespace\nmetadata: {name: demo, labels: {}}"]
    documents.extend(
        "apiVersion: v1\nkind: Pod\n"
        f"metadata: {{namespace: demo, name: p{i}, labels: {{}}}}"
        for i in range(count)
    )
    documents.extend(
        "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n"
        f"metadata: {{namespace: demo, name: g{i}}}\n"
        "spec: {podSelector: {}, policyTypes: [Ingress], ingress: []}"
        for i in range(policies)
    )
    return "\n---\n".join(documents) + "\n"


def verify(command, work):
    def run(before, after, code=0):
        proc = subprocess.run([*command, before, "--complete", "--compare-all", after],
                              capture_output=True, encoding="utf-8", timeout=90)
        if proc.returncode != code or proc.stderr:
            raise RuntimeError((command, before, after, proc.returncode, proc.stderr, proc.stdout[:200]))
        return proc.stdout.splitlines()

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
        message, = run(before, after, 3)
        assert message.startswith(f"UNSUPPORTED tcp.{at}:") and "same_access" not in message, message

    for text, code, prefix in [
        (original.replace("zone: east", "zone: north", 1), 3, "UNSUPPORTED after.doc[1].metadata.labels"),
        (original.replace("  labels: {role: api}", "", 1), 4, "INCOMPLETE after.doc[4].metadata.labels"),
        (original.replace("port: 443", "port: http"), 3, "UNSUPPORTED after.doc[7]"),
        (original + "---\nnull\n", 2, "INVALID after.doc[9]"),
    ]:
        message, = run(base, case("invalid", text), code)
        assert message.startswith(prefix) and "same_access" not in message, message


if __name__ == "__main__":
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
        print(f"{target}: 3 full comparisons, 4 budget refusals and 4 snapshot errors passed")
