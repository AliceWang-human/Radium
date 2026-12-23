import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import gate
from run import summary


def fixture(rust=382.25, electron=347.50):
    rows = []
    for run in range(1, 21):
        pair = []
        for shell, p95 in (("rust", rust), ("electron", electron)):
            elapsed = 250.0 if run < 19 else (p95 if run == 19 else 800.0)
            pair.append(dict(shell=shell, run=run, ready_ms=elapsed, tree_kib=4096,
                             core_kib=1024, tree_processes=2, transient_webkit_kib=0,
                             transient_webkit_count=0))
        rows.extend(pair if run % 2 else reversed(pair))
    rows.append({s: summary([r for r in rows if r["shell"] == s]) for s in ("rust", "electron")})
    return rows


def encode(rows):
    return "".join(json.dumps(row) + "\n" for row in rows)


class GateTest(unittest.TestCase):
    def status(self, rows):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bench.jsonl"
            path.write_text(encode(rows), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return gate.main(path)

    def test_rank_19_inclusive_threshold_and_no_rounding_of_limit(self):
        self.assertEqual(self.status(fixture()), 0)
        self.assertEqual(self.status(fixture(382.26)), 1)
        # 347.48 * 1.10 = 382.228. Rounding to two decimals would pass 382.23.
        self.assertEqual(self.status(fixture(382.23, 347.48)), 1)
        self.assertEqual(self.status(fixture(382.22, 347.48)), 0)

    def test_pair_order_duplicates_and_incomplete_files(self):
        rows = fixture()
        for bad in (rows[1:], rows[:-1], rows + rows[-1:], rows[:1] + rows,
                    rows[:2] + [rows[3], rows[2]] + rows[4:]):
            self.assertEqual(self.status(bad), 2)

    def test_invalid_samples_and_malformed_json(self):
        for key, value in (("run", True), ("ready_ms", 0), ("ready_ms", 3.141),
                           ("ready_ms", float("nan")), ("ready_ms", float("inf")),
                           ("tree_kib", -1), ("tree_processes", 1), ("core_kib", None)):
            rows = fixture()
            rows[0][key] = value
            self.assertEqual(self.status(rows), 2)
        raw = encode(fixture())
        for bad in ("{", raw.replace('"run": 1', '"run": 1, "run": 1', 1)):
            with self.assertRaises(ValueError):
                gate.evaluate(io.StringIO(bad))

    def test_all_summary_fields_checked(self):
        for field in fixture()[-1]["rust"]:
            rows = fixture()
            rows[-1]["rust"][field] += 1
            self.assertEqual(self.status(rows), 2)


if __name__ == "__main__":
    unittest.main()
