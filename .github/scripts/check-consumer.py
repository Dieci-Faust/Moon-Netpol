"""Run documented consumers against registry baselines and the unpacked module."""
import json
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIB = "Dieci-Faust/moon_netpol"
BASELINE = "0.1.0"
RELEASED = "0.2.0"
CANDIDATE = "0.3.0"
FWCHECK = "Dieci-Faust/moon_fwcheck"
CANDIDATE_FWCHECK = "0.5.0"
DEPENDENCIES = {
    "moonbit-community/yaml": "0.0.10",
    "moonbitlang/x": "0.5.10",
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def moon(folder, *args):
    return subprocess.run(
        ["moon", *args], cwd=folder, check=True, stdout=subprocess.PIPE,
        encoding="utf-8", timeout=180,
    ).stdout


def check_tree(folder, version, source):
    tree = json.loads(moon(folder, "tree", "--json"))
    require(tree["status"] == "success", tree)
    expected = {name: (number, "registry") for name, number in DEPENDENCIES.items()}
    # Both published baselines still resolve the original public fwcheck API.
    expected[FWCHECK] = (CANDIDATE_FWCHECK if version == CANDIDATE else "0.3.0", "registry")
    expected[LIB] = (version, source)
    for i, module in enumerate(tree["modules"]):
        if i != tree["root"]:
            actual = module["version"], module["source"]["kind"]
            require(expected.pop(module["name"], None) == actual, module)
            if module["name"] == LIB and source == "local":
                require((folder.parent / "candidate").samefile(module["source"]["path"]), module)
    require(not expected, expected)


def check_api(released, candidate):
    # Keep type bodies intact and allow new methods next to existing ones.
    def declarations(path):
        text = path.read_text(encoding="utf-8")
        text = re.sub(r"^//.*\n", "", text, flags=re.M)
        return set(re.split(r"\n\s*\n|\n(?=pub fn )", text.strip()))

    for file in ["pkg.generated.mbti", "manifest/pkg.generated.mbti"]:
        missing = declarations(released / file) - declarations(candidate / file)
        require(not missing, f"{file}: missing declarations {missing}")


def example(folder, package, code, expected):
    folder.mkdir()
    (folder / "moon.pkg").write_text(package, encoding="utf-8")
    (folder / "main.mbt").write_text(code, encoding="utf-8")
    moon(folder, "check", "--deny-warn")
    for target in ["wasm", "js"]:
        result = moon(folder, "run", ".", "--target", target, "--frozen", "--deny-warn")
        require(result.splitlines() == expected, f"{folder.name} {target}: {result!r}")


def client(folder, dependency):
    folder.mkdir()
    (folder / "moon.mod").write_text(
        f'name = "example/netpol_client"\nversion = "0.1.0"\nimport {{ "{LIB}@{dependency}", }}\n',
        encoding="utf-8",
    )


def fixture(module, name):
    yaml = (module / "fixtures" / name).read_text(encoding="utf-8")
    return "\n".join("    #|" + line for line in yaml.splitlines())


def scoped_example(folder, package, module, scoped):
    code = ("fn run() -> Unit raise @netpol.Problem {\n  let text =\n" +
            fixture(module, "cross.yaml") + "\n" + scoped +
            "}\n\nfn main { run() catch { _ => abort(\"query failed\") } }\n")
    example(folder, package, code, ["true", "false", "12"])


def comparison_example(caller, package, module, guide, folder, fixture_name, expected):
    text = (module / "docs" / guide).read_text(encoding="utf-8")
    comparison, = re.findall(r"```moonbit\n(.*?)```", text, re.S)
    code = ("fn run() -> Unit raise @netpol.Problem {\n  let original =\n" +
            fixture(module, "cross.yaml") + "\n  let revised =\n" +
            fixture(module, fixture_name) + "\n" + comparison +
            "}\n\nfn main { run() catch { _ => abort(\"comparison failed\") } }\n")
    example(caller / folder, package, code, expected)


def check_tcp_cli(candidate):
    # Four Pods, P = 65535. Both versions allow 7P+1 overall and 9P+1
    # per side. The two changed ingress peers trade 443 and change proof
    # on the other 2(P-1) points. Five pairs split at 443 into three ranges each.
    expected = [
        "TCP 1..65535 pairs=12 covered=786420 representatives=36 evidence_units=72 "
        "ranges=22 same_access=false evidence_only=131068 mode=summary-only details=omitted omitted_ranges=22",
        "final before_allowed=458746 before_denied=327674 after_allowed=458746 after_denied=327674 "
        "gained=1 lost=1 unchanged=786418",
        "egress before_allowed=589816 before_denied=196604 after_allowed=589816 after_denied=196604 "
        "gained=0 lost=0 unchanged=786420 isolation_changed=0 evidence_changed=0",
        "ingress before_allowed=589816 before_denied=196604 after_allowed=589816 after_denied=196604 "
        "gained=1 lost=1 unchanged=786418 isolation_changed=0 evidence_changed=131070",
    ]
    guide = (candidate / "docs/m2-6-4.md").read_text(encoding="utf-8")
    documented, = re.findall(r"```text\n(.*?)```", guide, re.S)
    require(documented.splitlines() == expected, "Unexpected documented TCP summary")
    # Switching from east to west admits blue/p at 443. At 442 ingress
    # still denies. At the representative port 1 only the port now misses.
    located = [
        expected[0].split(" mode=")[0] + " mode=locate details=selected omitted_ranges=21",
        *expected[1:],
        "selected=blue/p -> blue/q TCP 442",
        "ports=1..442 | blue/p -> blue/q TCP 1 | access=UNCHANGED | "
        "egress=UNCHANGED isolation_changed=false evidence_changed=false | "
        "ingress=UNCHANGED isolation_changed=false evidence_changed=true | evidence_only=true | "
        "before DENY | egress ALLOW isolated=false selected=[] | ingress DENY isolated=true "
        "selected=[blue/gate@doc[8].spec.ingress matched=[] missed=[0:peer+port]] | "
        "after DENY | egress ALLOW isolated=false selected=[] | ingress DENY isolated=true "
        "selected=[blue/gate@doc[8].spec.ingress matched=[] missed=[0:port]]",
    ]
    guide = (candidate / "docs/m2-6-5.md").read_text(encoding="utf-8")
    documented, = re.findall(r"```text\n(.*?)```", guide, re.S)
    require(documented.splitlines() == located, "Unexpected documented TCP location")
    for target in ["wasm", "js"]:
        args = ["run", "cmd/netpol", "--target", target, "--frozen", "--deny-warn",
                "--", "fixtures/cross.yaml", "--complete", "--compare-all", "fixtures/cross-west.yaml"]
        for flags, wanted in [(["--summary-only"], expected), (["--locate", "blue/p", "blue/q", "442"], located)]:
            result = moon(candidate, *args, *flags)
            require(result.splitlines() == wanted, f"candidate CLI {target} {flags}: {result!r}")


def verify(work):
    manifest = (ROOT / "moon.mod").read_text(encoding="utf-8")
    version = re.search(r'^version = "([^"]+)"', manifest, re.M).group(1)
    require(version == CANDIDATE, f"Expected {CANDIDATE}, found {version}")
    require(f'"{FWCHECK}@{CANDIDATE_FWCHECK}"' in manifest, "Unexpected candidate dependency")
    description = re.search(r'^description = "([^"]+)"', manifest, re.M).group(1)
    opening = (ROOT / "README.md").read_text(encoding="utf-8").split("\n\n", 2)[1]
    require(opening == description, "README opening differs from moon.mod description")
    archive = ROOT / "_build" / "publish" / f"Dieci-Faust-moon_netpol-{version}.zip"
    candidate = work / "candidate"
    with zipfile.ZipFile(archive) as bundle:
        names = bundle.namelist()
        require(len(set(names)) == len(names), "Duplicate package entries")
        required = {
            "LICENSE", "README.md", "moon.mod", "moon.pkg",
            "cmd/netpol/main.mbt", "cmd/netpol/moon.pkg",
            "fixtures/policies.yaml", "fixtures/cross.yaml", "fixtures/cross-local.yaml",
            "fixtures/cross-west.yaml", "fixtures/cross-split.yaml",
            "docs/m2-6-3.md", "docs/m2-6-4.md", "docs/m2-6-5.md", "manifest/green_tcp_test.mbt",
            "cmd/netpol/tcp.mbt", "cmd/netpol/locate_wbtest.mbt",
        }
        for folder in ["", "cmd/netpol", "manifest", "internal/syntax", "docs"]:
            for path in (ROOT / folder).iterdir():
                if path.suffix in {".mbt", ".mbti", ".pkg", ".md"} and path.is_file():
                    required.add(path.relative_to(ROOT).as_posix())
        missing = required.difference(names)
        require(not missing, f"Missing package files: {sorted(missing)}")
        for name in names:
            path = Path(name)
            require(not path.is_absolute() and ".." not in path.parts and
                    not any(p.startswith(".") or p in {"examples", "_build", "target"}
                            for p in path.parts), name)
            require(bundle.read(name) == (ROOT / path).read_bytes(), name)
        bundle.extractall(candidate)

    readme = (candidate / "README.md").read_text(encoding="utf-8")
    scoped, package, legacy = re.findall(r"```moonbit\n(.*?)```", readme, re.S)
    installs = [line.strip() for line in readme.splitlines() if line.strip().startswith(f"moon add {LIB}")]
    require(installs == [f"moon add {LIB}@{version}"], f"Unexpected README install commands: {installs}")
    caller = work / "caller"
    client(caller, BASELINE)
    expected = ["true", "false", "0"]
    example(caller / "legacy", package, legacy, expected)
    check_tree(caller, BASELINE, "registry")
    check_api(caller / ".mooncakes" / LIB, candidate)

    released = work / "released"
    client(released, RELEASED)
    example(released / "legacy", package, legacy, expected)
    scoped_example(released / "scoped", package, candidate, scoped)
    check_tree(released, RELEASED, "registry")
    check_api(released / ".mooncakes" / LIB, candidate)

    # Only the package under review joins the workspace. Keep all its
    # dependencies on the registry and the old caller's manifest unchanged.
    # Explicit placement prevents moon work init from finding a parent module
    # if the user's temporary directory lives under the project root.
    (work / "moon.work").write_text('members = ["./caller", "./candidate"]\n', encoding="utf-8")
    check_tree(caller, version, "local")
    for target in ["wasm", "js"]:
        result = moon(caller, "run", "legacy", "--target", target, "--deny-warn")
        require(result.splitlines() == expected, f"legacy {target}: {result!r}")
    scoped_example(caller / "scoped", package, candidate, scoped)
    comparison_example(caller, package, candidate, "m2-6-1.md", "comparison",
                       "cross-local.yaml", ["lost", "gained"])
    comparison_example(caller, package, candidate, "m2-6-2.md", "all_tcp",
                       "cross-west.yaml", ["786420", "false", "red/p", "blue/p"])
    check_tcp_cli(candidate)
    print(f"Verified {len(names)} files, {BASELINE} and {RELEASED} APIs, "
          "both comparisons and unpacked --summary-only and --locate CLI on Wasm and JS")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="netpol-consumer-") as temp:
        verify(Path(temp))
