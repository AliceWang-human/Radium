"""Check 20 alternating pairs from run.py. Exit 0 for pass, 1 for slow, 2 for invalid."""
import argparse
from decimal import Decimal
import json
from pathlib import Path
import sys

from run import summary

PAIRS = 20
SHELLS = ("rust", "electron")
COUNTERS = ("tree_kib", "core_kib", "tree_processes", "transient_webkit_kib", "transient_webkit_count")


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def read_row(stream, line):
    try:
        row = json.loads(stream.readline(), parse_float=Decimal, object_pairs_hook=unique_object)
    except ValueError as error:
        raise ValueError(f"line {line} missing or malformed ({error})") from error
    if not isinstance(row, dict):
        raise ValueError(f"expected an object on line {line}")
    return row


def evaluate(stream):
    samples = {name: [] for name in SHELLS}
    line = 0
    for run in range(1, PAIRS + 1):
        for name in (SHELLS if run % 2 else reversed(SHELLS)):
            line += 1
            row = read_row(stream, line)
            if (row.keys() != {"shell", "run", "ready_ms", *COUNTERS}
                    or type(row["run"]) is not int or row["run"] != run or row["shell"] != name):
                raise ValueError(f"expected complete {name} sample for run {run} on line {line}")
            elapsed = row["ready_ms"]
            if (type(elapsed) not in (int, Decimal) or elapsed <= 0
                    or Decimal(elapsed).as_tuple().exponent < -2):
                raise ValueError(f"invalid ready_ms on line {line}")
            if (any(type(row[key]) is not int or row[key] < 0 for key in COUNTERS)
                    or not 0 < row["core_kib"] < row["tree_kib"] or row["tree_processes"] < 2
                    or (row["transient_webkit_count"] == 0) != (row["transient_webkit_kib"] == 0)):
                raise ValueError(f"invalid process data on line {line}")
            samples[name].append(row)

    totals = read_row(stream, line + 1)
    if totals.keys() != samples.keys() or stream.readline():
        raise ValueError("expected one final summary for both shells")
    p95 = {}
    for name, rows in samples.items():
        # Reproduce run.py's float rounding for the summary only.
        expected = summary([dict(r, ready_ms=float(r["ready_ms"])) for r in rows])
        reported = totals[name]
        if (not isinstance(reported, dict) or reported.keys() != expected.keys()
                or type(reported["n"]) is not int
                or any(type(reported[k]) not in (int, Decimal) or reported[k] != Decimal(str(v))
                       for k, v in expected.items())):
            raise ValueError(f"{name} summary does not match raw samples")
        rank = (95 * len(rows) + 99) // 100
        p95[name] = sorted(Decimal(r["ready_ms"]) for r in rows)[rank - 1]
    return p95


def main(path):
    try:
        with path.open(encoding="utf-8") as stream:
            p95 = evaluate(stream)
    except (OSError, ValueError, ArithmeticError) as error:
        print(f"INVALID {error}", file=sys.stderr)
        return 2
    rust, electron = p95["rust"], p95["electron"]
    limit = electron * Decimal("1.10")
    passed = rust <= limit
    print(f"{'PASS' if passed else 'FAIL'} pairs={PAIRS} rust_p95_ms={rust:.2f} "
          f"electron_p95_ms={electron:.2f} limit_ms={limit:.3f} "
          f"change={(rust / electron - 1) * 100:+.4f}%")
    return 0 if passed else 1


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("jsonl", type=Path)
    sys.exit(main(cli.parse_args().jsonl))
