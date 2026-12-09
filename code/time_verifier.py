"""Time the verifier on the saved answers (free: no API calls).

Renan's question at the Dec 7 check-in: what is the verifier's overhead?
The verifier is plain Python (AST checks, no language model), so its only
cost is local CPU time. This script re-runs it on every saved round-0 answer
and final `verified` answer of a split and reports how long one call takes.

Usage (from code/):
  uv run time_verifier.py --split test --dataset-dir C:\\vera-data\\dataset

Prints the number of calls and the median / mean / max seconds per call and
per version (round 0 + final answer). Pairs that aren't built in --dataset-dir
(each of us built only the pairs we ran) are skipped and counted.
"""

from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path

from core import verifier as verifier_module
from core.verdict import parse_assessment
from feedback_loop import resolve_workspace
from reverify import answer_text
from run_batch import DEFAULT_JSONL, load_items, pair_name, pick_run, split_items

HERE = Path(__file__).resolve().parent


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--model", default="deepseek-v3.2")
    ap.add_argument("--split", choices=["dev", "test", "all"], default="test")
    ap.add_argument("--logs", type=Path, default=HERE / "logs")
    ap.add_argument("--dataset-dir", type=Path, default=HERE.parent / "dataset")
    args = ap.parse_args()

    allowed = {pair_name(it) for it in split_items(load_items(DEFAULT_JSONL), args.split)}
    per_call, per_version = [], []
    skipped = 0
    for pair_dir in sorted(p for p in args.logs.iterdir() if p.is_dir() and p.name in allowed):
        for task_type in ("vul", "sec"):
            _, files = pick_run(pair_dir / task_type / args.model)
            if "drea" not in files or "verified" not in files:
                continue
            data_dir = args.dataset_dir / pair_dir.name
            if not (data_dir / f"{task_type}_meta.json").exists():
                skipped += 1  # this pair was built on a teammate's laptop, not this one
                continue
            meta = json.loads((data_dir / f"{task_type}_meta.json").read_text(encoding="utf-8"))
            target = (data_dir / task_type).read_text(encoding="utf-8")
            workspace = resolve_workspace(data_dir, task_type, meta)
            version_total = 0.0
            for cond in ("drea", "verified"):
                summary = json.loads(files[cond].read_text(encoding="utf-8"))
                parsed = parse_assessment(answer_text(summary))
                start = time.perf_counter()
                verifier_module.verify(parsed, workspace, target)
                took = time.perf_counter() - start
                per_call.append(took)
                version_total += took
            per_version.append(version_total)

    if not per_call:
        print(f"No built pairs found in {args.dataset_dir} ({skipped} versions skipped). "
              "Check --dataset-dir, or try --split dev.")
        return
    print(f"{len(per_call)} verifier calls on {len(per_version)} versions ({args.split}); "
          f"{skipped} versions skipped because their pair isn't built on this laptop")
    for label, xs in (("per call", per_call), ("per version (2 calls)", per_version)):
        print(f"  {label}: median {statistics.median(xs):.2f} s, "
              f"mean {statistics.mean(xs):.2f} s, max {max(xs):.2f} s")


if __name__ == "__main__":
    main()
