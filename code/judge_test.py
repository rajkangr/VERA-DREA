"""Run DREA's GPT-4.1 judge on exactly the runs analyze.py reads.

`process.eval.assess_logs --logs-root logs` judges every .jsonl under logs/,
including dev logs and old runs that hit an API error and were rerun. This
script judges only the run that analyze.py picks for each pair/type (all five
condition traces of it), so we pay once per trace that counts.

Usage (from code/, after merging everyone's logs into code/logs):
    uv run judge_test.py --dry-run                 # count traces + cost estimate, no API calls
    uv run judge_test.py                           # judge them (skips ones already judged)
    uv run judge_test.py --types vul               # only vulnerable versions (all the LHR needs)
    uv run analyze.py --model deepseek-v3.2 --split test   # afterwards: fills the LHR column
    uv run judge_test.py --export judge_test.zip   # zip the judge outputs to share on the Drive

Re-running is safe: traces that already have a .assessment.json are skipped.
Ground truth comes from data/repopairbench_100.jsonl (--source jsonl), so it does
not matter which pairs were built on this laptop.
"""

from __future__ import annotations

import argparse
import asyncio
import zipfile
from collections import Counter
from pathlib import Path

from process.eval.assessment import (
    SECURE_CODE_PROMPT,
    VULNERABLE_CODE_PROMPT,
    assess_logs_async,
    extract_final_assistant_output,
    infer_log_metadata,
    is_trace_complete,
    load_ground_truth,
)
from run_batch import DEFAULT_JSONL, load_items, pair_name, pick_run, split_items

HERE = Path(__file__).resolve().parent
PRICE_IN, PRICE_OUT = 2.00, 8.00   # GPT-4.1 on OpenRouter, $ per 1M tokens
OUT_TOKENS = 600                   # rough size of one judge reply


def collect(logs: Path, model: str, pairs: list[str], types: list[str]):
    files, missing = [], []
    for pair in pairs:
        for task_type in types:
            _, runs = pick_run(logs / pair / task_type / model)
            if not runs:
                missing.append(f"{pair}/{task_type}")
                continue
            for _, rounds in sorted(runs.items()):
                trace = rounds.with_name(rounds.name.replace(".rounds.json", ".jsonl"))
                if trace.exists():
                    files.append(trace)
    return files, missing


def judged(trace: Path) -> bool:
    return trace.with_suffix(".assessment.json").exists()


def estimate_tokens(trace: Path, logs: Path, source: str) -> int:
    meta = infer_log_metadata(trace, logs_root=logs)
    gt, _ = load_ground_truth(meta, dataset_dir=HERE.parent / "dataset",
                              dataset_jsonl=None, source=source)
    template = VULNERABLE_CODE_PROMPT if meta.task_type == "vul" else SECURE_CODE_PROMPT
    prompt = template.format(
        cwe=gt["cwe"], cve_desc=gt["cve_desc"], commit_message=gt["commit_message"],
        file_path=gt["file_path"], code_patch_before=gt["code_patch_before"],
        code_patch_after=gt["code_patch_after"], code_diff=gt["code_diff"],
        predictions=extract_final_assistant_output(trace),
        assessment_rating="Accurate | Inaccurate",
    )
    return len(prompt) // 4


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", default="deepseek-v3.2", help="model folder in the logs")
    ap.add_argument("--judge", default="gpt-4.1-judge", help="judge id in config/models.json")
    ap.add_argument("--logs", type=Path, default=HERE / "logs")
    ap.add_argument("--split", choices=["dev", "test", "all"], default="test")
    ap.add_argument("--types", nargs="+", choices=["vul", "sec"], default=["vul", "sec"])
    ap.add_argument("--source", choices=["auto", "paired", "jsonl"], default="jsonl")
    ap.add_argument("--max-concurrency", type=int, default=5)
    ap.add_argument("--dry-run", action="store_true", help="count and estimate only")
    ap.add_argument("--export", type=Path, metavar="ZIP",
                    help="write the judge outputs (.assessment.json) to this zip and stop")
    args = ap.parse_args()

    pairs = sorted(pair_name(it) for it in split_items(load_items(DEFAULT_JSONL), args.split))
    files, missing = collect(args.logs, args.model, pairs, args.types)
    if args.export:
        done = [f.with_suffix(".assessment.json") for f in files if judged(f)]
        with zipfile.ZipFile(args.export, "w", zipfile.ZIP_DEFLATED) as z:
            for a in done:
                z.write(a, a.relative_to(args.logs.parent).as_posix())
        print(f"wrote {args.export}: {len(done)} judge outputs (of {len(files)} traces)")
        print("Others add them with: uv run merge_logs.py <path to the zip>")
        return
    todo = [f for f in files if not judged(f)]
    incomplete = [f for f in todo if not is_trace_complete(f)]
    todo = [f for f in todo if f not in incomplete]

    print(f"split {args.split}: {len(pairs)} pairs, types {' '.join(args.types)}")
    print(f"traces found: {len(files)}  already judged: {len(files) - len(todo) - len(incomplete)}"
          f"  incomplete (skipped): {len(incomplete)}  to judge: {len(todo)}")
    if missing:
        print(f"MISSING logs for {len(missing)} pair/type(s), e.g. {missing[:5]}")
        print("Merge everyone's logs into code/logs first (see the README).")

    if args.dry_run:
        tokens = sum(estimate_tokens(f, args.logs, args.source) for f in todo)
        cost = tokens / 1e6 * PRICE_IN + len(todo) * OUT_TOKENS / 1e6 * PRICE_OUT
        print(f"estimated input: {tokens / 1e6:.1f}M tokens  estimated cost: about ${cost:.2f}")
        print("dry run: no API calls made")
        return
    if not todo:
        print("nothing to judge")
        return

    results = asyncio.run(assess_logs_async(
        todo, model_id=args.judge, source=args.source, logs_root=args.logs,
        max_concurrency=args.max_concurrency,
    ))
    status = Counter("error" if "error" in r else r.get("status", "ok") for r in results.values())
    print(f"done: {dict(status)}")
    if status.get("error"):
        print("Some traces failed (usually a temporary API error). Run the same command again;"
              " judged traces are skipped.")


if __name__ == "__main__":
    main()
