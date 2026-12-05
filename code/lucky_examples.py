"""List candidate examples for the report (lucky hits fixed, false alarms fixed).

A candidate is a pair whose vulnerable version DREA's round 0 calls VULNERABLE
(correct) for the wrong reason, while `verified` also calls it VULNERABLE for
the right reason. A judge-only flip where the answer itself did not change
(same CWE and function) is listed separately as judge noise. "Wrong reason" comes from two places:
  judge  = the GPT-4.1 judge rated the reasoning Inaccurate (needs judge_test.py)
  strict = lucky_hits.py: wrong CWE or wrong root-cause function
Pairs flagged by both are the strongest examples and are listed first.

It also lists the patched versions where DREA raised a false alarm (VULNERABLE)
and `verified` correctly said SECURE: the backup example if no lucky hit was fixed.

Usage (from code/, after analyze.py and lucky_hits.py for the split):
    uv run lucky_examples.py
    uv run lucky_examples.py --split dev
Then open the pair's case in the logs (drea and verified traces) to write it up.
No API calls; free.
"""

from __future__ import annotations

import argparse
import csv
from pathlib import Path

HERE = Path(__file__).resolve().parent


def read(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as f:
        return list(csv.DictReader(f))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", default="deepseek-v3.2")
    ap.add_argument("--split", default="test")
    ap.add_argument("--ours", default="verified", help="condition to compare with DREA")
    ap.add_argument("--results", type=Path, default=HERE / "results")
    args = ap.parse_args()

    inst_path = args.results / f"instances_{args.model}_{args.split}.csv"
    inst = read(inst_path)
    if not inst:
        raise SystemExit(f"{inst_path} not found: run analyze.py --split {args.split} first")
    vul = {(r["pair"], r["condition"]): r for r in inst if r["type"] == "vul"}
    strict = {(r["pair_id"], r["condition"]): r["lucky_hit"] == "True"
              for r in read(args.results / f"lucky_hits_{args.model}_{args.split}.csv")}
    if not strict:
        print("(no lucky_hits CSV: run lucky_hits.py --split", args.split, "for the strict check)")

    rows, same_answer = [], []
    for (pair, cond), d in vul.items():
        o = vul.get((pair, args.ours))
        if cond != "drea" or not o or d["correct"] != "True" or o["correct"] != "True":
            continue
        judge = d["reasoning"] == "Inaccurate" and o["reasoning"] == "Accurate"
        strict_hit = strict.get((pair, "drea")) is True and strict.get((pair, args.ours)) is False
        changed = any(d[k] != o[k] for k in ("pred_cwe", "pred_function"))
        if judge and not strict_hit and not changed:
            same_answer.append(pair)  # the judge flipped on the same claim: not a fix
            continue
        if judge or strict_hit:
            rows.append((judge and strict_hit, judge, strict_hit, pair, d, o))
    rows.sort(key=lambda x: (not x[0], not x[1], x[3]))

    judged = sum(1 for r in vul.values() if r["reasoning"])
    print(f"{args.split}: {judged} vulnerable-version answers have a judge rating")
    if not rows:
        print(f"Lucky hits fixed: none (no pair where DREA was lucky and {args.ours} was right"
              " for the right reason)")
    else:
        print(f"Lucky hits fixed: {len(rows)} candidate pair(s), strongest first:")
        for both, judge, strict_hit, pair, d, o in rows:
            why = "judge + strict" if both else ("judge" if judge else "strict")
            print(f"  {pair:32s} [{why}]  DREA: {d['pred_cwe'] or '?'} in {d['pred_function'] or '?'}"
                  f"  ->  {args.ours}: {o['pred_cwe'] or '?'} in {o['pred_function'] or '?'}")

    if same_answer:
        print(f"Not counted ({len(same_answer)}): the judge rated DREA Inaccurate and {args.ours}"
              " Accurate, but the CWE and function are unchanged, so it is judge noise:")
        print("  " + ", ".join(sorted(same_answer)))

    sec = {(r["pair"], r["condition"]): r for r in inst if r["type"] == "sec"}
    fixed = sorted((pair, sec[(pair, args.ours)]["stop"]) for (pair, cond), d in sec.items()
                   if cond == "drea" and d["correct"] == "False"
                   and sec.get((pair, args.ours), {}).get("correct") == "True")
    print(f"False alarms fixed (patched version: DREA said VULNERABLE, {args.ours} said SECURE):"
          f" {len(fixed)}")
    for pair, stop in fixed:
        print(f"  {pair:32s} stop reason: {stop or '?'}")


if __name__ == "__main__":
    main()
