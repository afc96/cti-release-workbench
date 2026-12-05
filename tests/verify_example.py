"""Replay both published example files using the same CLI as a reviewer."""
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def run_cli(*args):
    return subprocess.check_output(
        [sys.executable, "-m", "cti_workbench", *args],
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
    )


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        candidate = Path(directory) / "candidate.json"
        run_cli("replay", "fixtures/inputs/d01.json", candidate)
        if candidate.read_bytes() != (ROOT / "examples/d01-redacted.json").read_bytes():
            raise SystemExit("Redacted example differs from CLI output")
        score = json.loads(run_cli("score", candidate, "fixtures/scorer/d01-answer.json"))
        if not score["passed"] or score != json.loads((ROOT / "examples/d01-score.json").read_bytes()):
            raise SystemExit("Published blocking score differs from CLI output")
        print("Example bundle and blocking score reproduced.")
