"""Merge everyone's log zips into code/logs, whatever the zip layout.

Some zips have the pair folders at the top, others inside a logs/ folder, and
some were made on Windows with backslashes in the names. This script finds each
pair folder (e.g. Calendarinho_5b0e19c8) wherever it sits and copies it to
code/logs/<pair>/..., skipping _batch/ and never overwriting a different file.

Usage (from code/):
    uv run merge_logs.py ..\\..\\logs_saksham.zip ..\\..\\logs_renan.zip ..\\..\\logs_raj.zip ..\\..\\logs_tamanna.zip
    uv run merge_logs.py --check          # only count which test pairs are in code/logs
Then:
    uv run run_batch.py --model deepseek-v3.2 --split test --dry-run   # must say 0 job(s) to run
    uv run analyze.py --model deepseek-v3.2 --split test
No API calls; free. Files already in code/logs with the same size are left alone.
"""

from __future__ import annotations

import argparse
import zipfile
from pathlib import Path, PurePosixPath

from run_batch import DEFAULT_JSONL, load_items, pair_name, split_items

HERE = Path(__file__).resolve().parent


def merge_zip(zpath: Path, logs: Path, known: set[str]) -> tuple[set[str], int, int, list[str]]:
    pairs, new, same, conflicts = set(), 0, 0, []
    with zipfile.ZipFile(zpath) as z:
        for info in z.infolist():
            name = info.filename.replace("\\", "/")
            if name.endswith("/"):
                continue
            parts = PurePosixPath(name).parts
            idx = next((i for i, p in enumerate(parts) if p in known), None)
            if idx is None or "_batch" in parts:
                continue
            rel = PurePosixPath(*parts[idx:])
            target = logs / rel
            pairs.add(parts[idx])
            if target.exists():
                if target.stat().st_size == info.file_size:
                    same += 1
                else:
                    conflicts.append(str(rel))
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, target.open("wb") as dst:
                dst.write(src.read())
            new += 1
    return pairs, new, same, conflicts


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("zips", nargs="*", type=Path)
    ap.add_argument("--logs", type=Path, default=HERE / "logs")
    ap.add_argument("--check", action="store_true", help="only count the test pairs in code/logs")
    args = ap.parse_args()

    items = load_items(DEFAULT_JSONL)
    known = {pair_name(it) for it in items}
    test = {pair_name(it) for it in split_items(items, "test")}
    args.logs.mkdir(parents=True, exist_ok=True)

    if not args.check:
        if not args.zips:
            ap.error("give the zip files to merge, or --check")
        for z in args.zips:
            pairs, new, same, conflicts = merge_zip(z, args.logs, known)
            print(f"{z.name}: {len(pairs)} pair folders ({len(pairs & test)} test), "
                  f"{new} files copied, {same} already there")
            for c in conflicts[:10]:
                print(f"  CONFLICT (kept the existing file): {c}")
            if len(conflicts) > 10:
                print(f"  ... {len(conflicts) - 10} more conflicts")

    present = {p.name for p in args.logs.iterdir() if p.is_dir()} & test
    print(f"test pairs in {args.logs}: {len(present)}/{len(test)}")
    if len(present) < len(test):
        print("missing: " + ", ".join(sorted(test - present)[:10]))


if __name__ == "__main__":
    main()
