"""Pick the cases we hand-check for lucky hits, and write each one up to read.

A case is one correct VULNERABLE answer on a vulnerable version (a true
positive). Half come from DREA's round 0 and half from `verified`, each from a
different pair. The sample is fixed by --seed, so everyone gets the same cases.

Usage (from code/, after merging everyone's logs into code/logs):
    uv run sample_handcheck.py
Writes:
    results/handcheck_test.csv        one row per case: who checks it, and blank
                                      columns for the answer
    results/handcheck_test/case_NN.md the ground truth (CVE, CWE, file, the fix)
                                      and the model's final report, side by side

For each case, read the fix and the report, then fill in `your_verdict`:
  right  = it names the real bug (right root-cause function and the right kind of flaw)
  lucky  = it says VULNERABLE but blames the wrong function, the wrong flaw, or code that
           isn't the real problem
  unsure = you can't tell (say why in `note`)
No API calls; free.
"""

from __future__ import annotations

import argparse
import csv
import difflib
import json
import random
import re
from pathlib import Path

from analyze import collect
from process.eval.assessment import extract_final_assistant_output
from run_batch import DEFAULT_JSONL, load_items, pair_name, pick_run, split_items

HERE = Path(__file__).resolve().parent
CONDITIONS = ("drea", "verified")


def vuln_entries(item: dict) -> list[dict]:
    v = item.get("vuln_data") or []
    return v if isinstance(v, list) else [v]


def fix_diff(item: dict, max_lines: int = 80) -> str:
    out = []
    for v in vuln_entries(item):
        diff = difflib.unified_diff(
            (v.get("code_before") or "").splitlines(), (v.get("code_after") or "").splitlines(),
            fromfile=f"{v.get('file_path', '?')} (vulnerable)",
            tofile=f"{v.get('file_path', '?')} (patched)", lineterm="")
        out.extend(diff)
    if len(out) > max_lines:
        out = out[:max_lines] + [f"... ({len(out) - max_lines} more lines; see the commit)"]
    return "\n".join(out) or "(no code in the dataset entry)"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", default="deepseek-v3.2")
    ap.add_argument("--logs", type=Path, default=HERE / "logs")
    ap.add_argument("--split", choices=["dev", "test"], default="test")
    ap.add_argument("--n", type=int, default=30, help="cases in total (half per condition)")
    ap.add_argument("--seed", type=int, default=371)
    ap.add_argument("--people", nargs="+", default=["Saksham", "Raj", "Renan", "Tamanna"])
    ap.add_argument("--out", type=Path, default=HERE / "results")
    args = ap.parse_args()

    items = {pair_name(it): it for it in split_items(load_items(DEFAULT_JSONL), args.split)}
    rows = collect(args.logs, args.model, set(items))
    rng = random.Random(args.seed)

    cases, used = [], set()
    per_cond = args.n // len(CONDITIONS)
    for cond in CONDITIONS:
        tps = sorted(p for (p, t, c), r in rows.items()
                     if c == cond and t == "vul" and r["final"] == "VULNERABLE" and p not in used)
        picked = rng.sample(tps, min(per_cond, len(tps)))
        used.update(picked)
        cases += [(p, cond) for p in picked]
    rng.shuffle(cases)

    case_dir = args.out / f"handcheck_{args.split}"
    case_dir.mkdir(parents=True, exist_ok=True)
    table = []
    for n, (pair, cond) in enumerate(cases, 1):
        person = args.people[(n - 1) % len(args.people)]
        item, srr = items[pair], rows[(pair, "vul", cond)]["srr"]
        _, files = pick_run(args.logs / pair / "vul" / args.model)
        trace = files[cond].with_name(files[cond].name.replace(".rounds.json", ".jsonl"))
        functions = sorted({m for v in vuln_entries(item)
                            for m in re.findall(r"^\s*(?:async\s+)?def\s+(\w+)", v.get("code_before") or "", re.M)})
        md = case_dir / f"case_{n:02d}.md"
        md.write_text("\n".join([
            f"# Case {n:02d}: {pair} ({cond}) - checked by {person}",
            "",
            "## Ground truth (RepoPairBench)",
            f"- CVE: {', '.join(item.get('cve_ids') or []) or '?'}",
            f"- CWE: {', '.join(item.get('cwe_ids') or []) or '?'}",
            f"- Fixed file: {', '.join(v.get('file_path', '?') for v in vuln_entries(item))}",
            f"- Fixed function(s): {', '.join(functions) or '?'}",
            f"- Commit: {item.get('repo_url', '')}/commit/{item.get('commit_hash', '')}",
            "",
            "The fix (vulnerable -> patched):",
            "```diff", fix_diff(item), "```",
            "",
            f"## The model's final report ({cond}, vulnerable version)",
            f"Predicted CWE: {srr.get('cwe') or '?'}; function: {srr.get('root_cause_function') or '?'}",
            "",
            extract_final_assistant_output(trace).strip() or "(empty report)",
            "",
            "## Your answer (put it in handcheck_test.csv)",
            "right / lucky / unsure, plus one line saying why.",
        ]), encoding="utf-8")
        table.append({
            "case": f"{n:02d}", "person": person, "pair": pair, "condition": cond,
            "gt_cwe": ";".join(item.get("cwe_ids") or []), "pred_cwe": srr.get("cwe") or "",
            "gt_functions": ";".join(functions),
            "pred_function": srr.get("root_cause_function") or "", "your_verdict": "", "note": "",
            "file": f"results/handcheck_{args.split}/{md.name}",
        })

    out_csv = args.out / f"handcheck_{args.split}.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(table[0]))
        w.writeheader()
        w.writerows(table)
    counts = {p: sum(r["person"] == p for r in table) for p in args.people}
    by_cond = {c: sum(r["condition"] == c for r in table) for c in CONDITIONS}
    print(f"{len(table)} cases (" + ", ".join(f"{c}: {k}" for c, k in by_cond.items()) + ")")
    print("per person: " + ", ".join(f"{p} {k}" for p, k in counts.items()))
    print(f"Wrote {out_csv} and {case_dir}/case_01.md ... case_{len(table):02d}.md")


if __name__ == "__main__":
    main()
