"""Fail unless all three runtimes independently agree with the complete fixture set."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))
from unifasty.contracts import KINDS, decode, load_validators


def run(folder, *args):
    exe = shutil.which(args[0] + (".bat" if args[0] == "mix" and os.name == "nt" else ""))
    if not exe:
        raise RuntimeError(f"missing {args[0]}")
    output = subprocess.check_output([exe, *args[1:]], cwd=ROOT / folder, timeout=300)
    return decode(output.splitlines()[-1])


def main():
    directory = ROOT / "contracts"
    cases = decode((directory / "cases.json").read_bytes())
    expected = {c["name"]: c["valid"] for c in cases}
    if len(cases) != len(expected) or not all(type(b) is bool for b in expected.values()):
        raise ValueError("duplicate case or non-boolean expectation")
    if {(c["schema"], c["valid"]) for c in cases} != {(s, b) for s in KINDS for b in (True, False)}:
        raise ValueError("missing positive or negative coverage")
    schemas = load_validators(directory)
    results = {
        "Python": {c["name"]: schemas[c["schema"]].is_valid(c["value"]) for c in cases},
        "Rust": run("edge", "cargo", "run", "--locked", "--quiet", "--bin", "check-contracts"),
        "Elixir": run("control", "mix", "run", "scripts/check.exs"),
    }
    for runtime, result in results.items():
        mismatch = [k for k in expected.keys() | result.keys() if result.get(k) is not expected.get(k)]
        if mismatch or result.keys() != expected.keys():
            raise AssertionError(f"{runtime}: {mismatch}")
        print(f"{runtime}: PASS {len(result)} cases")


if __name__ == "__main__":
    main()
