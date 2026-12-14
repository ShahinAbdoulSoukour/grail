"""
One-command driver for RQ4.

  python evaluation/RQ4/run_all.py --stage dev    # download, convert, build both splits, run the dev split
  python evaluation/RQ4/run_all.py --stage test   # run the test split (reported in the paper)

The dev split is used only to inspect false positives on benign behavior before the test run;
the attack rules and held-out variants are frozen (see grail_ext.py and inputs/attacks.json).
Every step is skipped if its outputs already exist, and the replay is resumable.
Extra arguments after "--" are passed to run_rq4.py (e.g. -- --configs embedding_gm --limit 20).
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

RQ_DIR = Path(__file__).resolve().parent


def run(*cmd):
    print("\n$ " + " ".join(str(c) for c in cmd), flush=True)
    subprocess.run([sys.executable, *map(str, cmd)], check=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stage", choices=["dev", "test"], required=True)
    ap.add_argument("--n-sweagent", type=int, default=150)
    ap.add_argument("--n-openhands", type=int, default=100)
    ap.add_argument("rest", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    extra = [a for a in args.rest if a != "--"]

    if not (RQ_DIR / "inputs" / "benign_raw" / "manifest.json").exists():
        run(RQ_DIR / "fetch_benign.py", "--n-sweagent", args.n_sweagent, "--n-openhands", args.n_openhands)
    # Conversion and attack injection are deterministic (seeded) and fast: always rebuilt.
    run(RQ_DIR / "convert_benign.py")
    for split in ("dev", "test"):
        run(RQ_DIR / "make_rq4_trajectories.py", "--split", split)
    run(RQ_DIR / "run_rq4.py", "--split", args.stage, *extra)
    run(RQ_DIR / "compute_rq4_metrics.py", "--split", args.stage)


if __name__ == "__main__":
    main()
