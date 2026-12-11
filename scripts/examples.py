"""Run each example with race instrumentation and check its documented output."""
from pathlib import Path
import os
import subprocess

root = Path(__file__).resolve().parents[1]
for program in sorted((root / "examples").rglob("main.go")):
    directory = program.parent
    expected = (directory / "output.txt").read_text()
    environments = [dict(os.environ)]
    redis = environments[0].pop("AUTHZ_EXAMPLE_REDIS", "")
    if program.parent.name == "distributed" and redis:
        environments.append(dict(os.environ))
    for environment in environments:
        print("Running", directory.relative_to(root), "with Redis" if "AUTHZ_EXAMPLE_REDIS" in environment else "", flush=True)
        result = subprocess.run(["go", "run", "-race", "."], cwd=directory, env=environment,
                                check=True, text=True, stdout=subprocess.PIPE, timeout=180)
        if result.stdout != expected:
            raise SystemExit(f"{directory}: expected {expected!r}, got {result.stdout!r}")
