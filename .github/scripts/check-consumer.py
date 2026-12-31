"""Run README consumers against the registry baseline and the unpacked candidate."""
import json
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIB = "Dieci-Faust/moon_netpol"
BASELINE = "0.1.0"
CANDIDATE = "0.2.0"
DEPENDENCIES = {
    "Dieci-Faust/moon_fwcheck": "0.3.0",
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
    expected[LIB] = (version, source)
    for i, module in enumerate(tree["modules"]):
        if i != tree["root"]:
            actual = module["version"], module["source"]["kind"]
            require(expected.pop(module["name"], None) == actual, module)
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


def verify(work):
    manifest = (ROOT / "moon.mod").read_text(encoding="utf-8")
    version = re.search(r'^version = "([^"]+)"', manifest, re.M).group(1)
    require(version == CANDIDATE, f"Expected {CANDIDATE}, found {version}")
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
            "fixtures/policies.yaml", "fixtures/cross.yaml",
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
    require(f"moon add {LIB}@{version}" in readme.splitlines(),
            f"README must install {LIB}@{version}")
    caller = work / "caller"
    caller.mkdir()
    (caller / "moon.mod").write_text(
        f'name = "example/netpol_client"\nversion = "0.1.0"\nimport {{ "{LIB}@{BASELINE}", }}\n',
        encoding="utf-8",
    )
    expected = ["true", "false", "0"]
    example(caller / "legacy", package, legacy, expected)
    check_tree(caller, BASELINE, "registry")
    check_api(caller / ".mooncakes" / LIB, candidate)

    # Only the package under review joins the workspace. Keep all its
    # dependencies on the registry and the old caller's manifest unchanged.
    moon(work, "work", "init", "caller", "candidate")
    check_tree(caller, version, "local")
    for target in ["wasm", "js"]:
        result = moon(caller, "run", "legacy", "--target", target, "--deny-warn")
        require(result.splitlines() == expected, f"legacy {target}: {result!r}")
    yaml = (candidate / "fixtures/cross.yaml").read_text(encoding="utf-8")
    literal = "\n".join("    #|" + line for line in yaml.splitlines())
    code = ("fn run() -> Unit raise @netpol.Problem {\n  let text =\n" + literal +
            "\n" + scoped + "}\n\nfn main { run() catch { _ => abort(\"query failed\") } }\n")
    example(caller / "scoped", package, code, ["true", "false", "12"])
    print(f"Verified {len(names)} files, {BASELINE} API and {version} consumers on Wasm and JS")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="netpol-consumer-") as temp:
        verify(Path(temp))
