"""Run each example with race and coverage instrumentation and check its output."""
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import subprocess

root = Path(__file__).resolve().parents[1]
with TemporaryDirectory() as temp:
    binary = Path(temp) / "example"
    for program in sorted((root / "examples").rglob("main.go")):
        directory = program.parent
        expected = (directory / "output.txt").read_text()
        subprocess.run(["go", "build", "-race", "-cover", "-coverpkg=github.com/goforj/authz/...",
                        "-o", binary, "."], cwd=directory, check=True, timeout=300)
        environments = [dict(os.environ, GOCOVERDIR=temp)]
        redis = environments[0].pop("AUTHZ_EXAMPLE_REDIS", "")
        if directory.name == "distributed" and redis:
            environments.append(dict(os.environ, GOCOVERDIR=temp))
        for environment in environments:
            print("Running", directory.relative_to(root),
                  "with Redis" if "AUTHZ_EXAMPLE_REDIS" in environment else "", flush=True)
            result = subprocess.run([binary], cwd=directory, env=environment,
                                    check=True, text=True, stdout=subprocess.PIPE, timeout=30)
            if result.stdout != expected:
                raise SystemExit(f"{directory}: expected {expected!r}, got {result.stdout!r}")
    subprocess.run(["go", "tool", "covdata", "percent", "-i="+temp], check=True)
