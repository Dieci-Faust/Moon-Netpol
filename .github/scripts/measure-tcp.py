"""Measure the two M2.6.2 fixtures on Windows with Native release and MSVC.

Run in an isolated source copy: python -X utf8 .github/scripts/measure-tcp.py
Optionally pass --cli PATH to a Native release netpol.exe from this same copy.
Each sample is a fresh process. Wall time includes launch, both file reads,
YAML parsing, validation, comparison, summary output and exit, not compilation.
PeakWorkingSetSize is the OS high-water mark for that process, in bytes.
Separate volume runs measure the full CLI and every formatted pointwise
evidence row. Count CRLF as on Windows Native, without saving huge reports.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from time import perf_counter_ns


ROOT = Path.cwd()
LIB = "Dieci-Faust/moon_netpol"
# docs/m2-6-2.md: 12 * 65535 attempts. Each row is old, new, gained, lost, same.
EXPECTED = {
    "west": [
        "final 458746 458746 1 1 786418",
        "egress 589816 589816 0 0 786420",
        "ingress 589816 589816 1 1 786418",
    ],
    "add80": [
        "final 458746 458746 0 0 786420",
        "egress 589816 589816 0 0 786420",
        "ingress 589816 589817 1 0 786419",
    ],
}

PKG = '''import {
  "Dieci-Faust/moon_netpol" @policy,
  "Dieci-Faust/moon_netpol/manifest",
  "moonbitlang/core/env",
  "moonbitlang/core/encoding/utf8",
  "moonbitlang/x/fs",
}

pkgtype(kind: "executable")
'''

PROGRAM = r'''///|
fn count(values : Array[Int64], a : Bool, b : Bool) -> Unit {
  if a { values[0] = values[0] + 1L }
  if b { values[1] = values[1] + 1L }
  let i = if a == b { 4 } else if b { 2 } else { 3 }
  values[i] = values[i] + 1L
}

///|
fn report(name : String, c : Array[Int64]) -> Unit {
  println("\{name} \{c[0]} \{c[1]} \{c[2]} \{c[3]} \{c[4]}")
}

///|
fn emit(name : String, c : @policy.PermissionCounts) -> Unit {
  report(name, [c.before_allowed, c.after_allowed, c.gained, c.lost, c.unchanged])
}

///|
fn run() -> Unit raise {
  let args = @env.args()
  let old = @manifest.parse_cluster(@fs.read_file_to_string(args[2]), complete=true)
  let fresh = @manifest.parse_cluster(@fs.read_file_to_string(args[3]), complete=true)
  if args[1] == "all" {
    let result = @policy.compare_all_tcp(old, fresh)
    emit("final", result.access)
    emit("egress", result.egress.access)
    emit("ingress", result.ingress.access)
    return
  }
  let volume = args[1] == "volume"
  guard volume || args[1] == "point" else { abort("unknown mode") }
  let mut bytes = 0L
  let access = Array::make(5, 0L)
  let outgoing = Array::make(5, 0L)
  let incoming = Array::make(5, 0L)
  for src in old.pods {
    for dst in old.pods {
      if src.id == dst.id { continue }
      // 127 full batches and a final batch of 511, per directed pair.
      for batch in 0..<128 {
        let size = if batch == 127 { 511 } else { 512 }
        let queries : Array[@policy.ScopedQuery] = Array::makei(size, i => {
          { source: src.id, destination: dst.id, port: batch * 512 + i + 1, }
        })
        for row in @policy.compare_scoped_many(old, fresh, queries) {
          if volume {
            bytes += @utf8.encode(render_comparison(row)).length().to_int64() + 2L
          }
          count(access, row.before.allowed(), row.after.allowed())
          count(outgoing, row.before.egress.allowed(), row.after.egress.allowed())
          count(incoming, row.before.ingress.allowed(), row.after.ingress.allowed())
        }
      }
    }
  }
  report("final", access)
  report("egress", outgoing)
  report("ingress", incoming)
  if volume { println(bytes) }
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
'''


def build(work):
    # Never create a workspace in the source root. Copy only module sources,
    # excluding existing build outputs, locally installed packages and scripts.
    candidate = work / "candidate"
    client = work / "client"
    main = client / "cmd/measure"
    main.mkdir(parents=True)
    for folder in ("", "manifest", "internal/syntax"):
        dest = candidate / folder
        dest.mkdir(parents=True, exist_ok=True)
        for path in (ROOT / folder).iterdir():
            if path.is_file() and (path.suffix == ".mbt" or path.name in {"moon.mod", "moon.pkg"}):
                shutil.copyfile(path, dest / path.name)
    (work / "moon.work").write_text('members = ["./client", "./candidate"]\n', encoding="utf-8")
    manifest = (candidate / "moon.mod").read_text(encoding="utf-8")
    version, = re.findall(r'^version = "([^"]+)"', manifest, re.M)
    (client / "moon.mod").write_text(
        'name = "example/tcp_measure"\nversion = "0.1.0"\n'
        f'import {{ "{LIB}@{version}", "moonbitlang/x@0.5.10", }}\n', encoding="utf-8",
    )
    (main / "moon.pkg").write_text(PKG, encoding="utf-8")
    (main / "main.mbt").write_text(PROGRAM, encoding="utf-8")
    shutil.copyfile(ROOT / "cmd/netpol/render.mbt", main / "render.mbt")
    tree = json.loads(subprocess.check_output(["moon", "tree", "--json"], cwd=client))
    sources = [m["source"] for m in tree["modules"] if m["name"] == LIB and m["version"] == version]
    if (tree["status"] != "success" or len(sources) != 1 or
            sources[0]["kind"] != "local" or not candidate.samefile(sources[0]["path"])):
        raise RuntimeError("Expected the local source copy")
    subprocess.run(["moon", "build", "cmd/measure", "--target", "native", "--release",
                    "--deny-warn"], cwd=client, check=True)
    exe, = work.rglob("measure.exe")
    return exe


class MemoryCounters(ctypes.Structure):
    # PROCESS_MEMORY_COUNTERS: two DWORDs and eight SIZE_T fields.
    _fields_ = [("cb", ctypes.c_uint32), ("page_faults", ctypes.c_uint32),
                ("peak_working_set", ctypes.c_size_t), ("rest", ctypes.c_size_t * 7)]


def sample(exe, mode, old, new, want):
    start = perf_counter_ns()
    with subprocess.Popen([exe, mode, old, new], stdout=subprocess.PIPE) as process:
        try:
            output, _ = process.communicate(timeout=300)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise
        elapsed = perf_counter_ns() - start
        if process.returncode or output.decode("utf-8").splitlines() != want:
            raise RuntimeError((mode, process.returncode, output, want))
        # Retain the Windows process handle until the kernel counters are read.
        info = MemoryCounters()
        info.cb = ctypes.sizeof(info)
        get_memory = ctypes.WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo
        get_memory.argtypes = [ctypes.c_void_p, ctypes.POINTER(MemoryCounters), ctypes.c_uint32]
        get_memory.restype = ctypes.c_int
        if not get_memory(int(process._handle), ctypes.byref(info), info.cb):
            raise ctypes.WinError(ctypes.get_last_error())
        if not info.peak_working_set:
            raise RuntimeError("Missing peak working set")
        return {"mode": mode, "elapsed_ms": round(elapsed / 1e6, 3),
                "peak_working_set_bytes": info.peak_working_set, "summary_bytes": len(output)}


def measure(work, cli, repeat):
    old = ROOT / "fixtures/cross.yaml"
    west = ROOT / "fixtures/cross-west.yaml"
    add80 = work / "cross-add80.yaml"
    base = old.read_text(encoding="utf-8")
    peer = "namespaceSelector: {matchLabels: {zone: east}}"
    if (base.count(peer) != 1 or not base.endswith("      port: 443\n") or
            west.read_text(encoding="utf-8") != base.replace(peer, peer.replace("east", "west"))):
        raise RuntimeError("Review fixture changes against docs/m2-6-2.md")
    add80.write_text(base + "    - protocol: TCP\n      port: 80\n", encoding="utf-8", newline="\n")
    exe = build(work)
    for name, new in [("west", west), ("add80", add80)]:
        results = []
        for i in range(repeat):
            for mode in ("all", "point"):
                results.append({"sample": i + 1, **sample(exe, mode, old, new, EXPECTED[name])})
        report_bytes = None
        point_bytes = None
        if cli:
            output = subprocess.check_output([cli, old, "--complete", "--compare-all", new], timeout=60)
            if not output.startswith(b"TCP 1..65535 pairs=12 covered=786420 ") or not output.endswith(b"\r\n"):
                raise RuntimeError("Expected Native report with Windows line endings")
            report_bytes = len(output)
            rows = subprocess.check_output([exe, "volume", old, new], timeout=300).decode().splitlines()
            if rows[:-1] != EXPECTED[name]:
                raise RuntimeError("Pointwise volume run disagrees with summary")
            point_bytes = int(rows[-1])
        print(json.dumps({"case": name, "verified_summary": EXPECTED[name], "samples": results,
                          "full_cli_bytes": report_bytes, "point_evidence_bytes": point_bytes}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, help="Also count full report bytes using this netpol.exe")
    parser.add_argument("--repeat", type=int, default=1, help="Fresh processes per case and mode")
    args = parser.parse_args()
    if os.name != "nt" or args.repeat < 1:
        parser.error("Requires Windows and a positive repeat count")
    (ROOT / "_build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "_build", prefix="measure-tcp-") as folder:
        measure(Path(folder), args.cli, args.repeat)
