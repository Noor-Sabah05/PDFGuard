"""python -m evaluation [--repeats N] [--out DIR] [--samples]

Writes evaluation_results.json and .csv. Uses throwaway databases; your data directory is not touched.
"""

import argparse
import csv
import json
import logging
import tempfile
from pathlib import Path

from backend.app.config import REPO_ROOT
from evaluation.corpus import build_corpus
from evaluation.runner import run_evaluation


def write_reports(results: dict, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "evaluation_results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    records = results["records"]
    with (out / "evaluation_results.csv").open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)


def write_samples(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for doc in build_corpus():
        (directory / f"{doc.id}_{doc.label}.pdf").write_bytes(doc.data)


def main() -> int:
    parser = argparse.ArgumentParser(prog="evaluation")
    parser.add_argument("--repeats", type=int, default=3, help="extra re-runs per corpus file for latency figures")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "reports")
    parser.add_argument("--samples", action="store_true", help="also write the harmless sample PDFs for a demo")
    args = parser.parse_args()

    logging.disable(logging.CRITICAL)
    with tempfile.TemporaryDirectory(prefix="pdfguard-eval-", ignore_cleanup_errors=True) as work:
        results = run_evaluation(Path(work), repeats=max(0, args.repeats))
    write_reports(results, args.out)
    if args.samples:
        write_samples(args.out / "samples")

    for record in results["records"]:
        print(f"{record['status'].upper():<5} {record['id']:<8} {record['title']:<42} {record['actual'][:90]}")
    print("\nsummary:", results["summary"])
    print(json.dumps(results["metrics"], indent=2))
    print(f"\nreports written to {args.out}")
    return 1 if results["summary"]["fail"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
