"""Synthetic telemetry only. No app or eight-hour measurement is started."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("metrics", Path(__file__).with_name("verification-metrics.py"))
metrics = importlib.util.module_from_spec(spec)
spec.loader.exec_module(metrics)


class TelemetryTests(unittest.TestCase):
    def test_failed_only_and_unobserved_sessions(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "samples.jsonl"
            rows = [dict(session=i, elapsed=0, cpu=0, rssMiB=10, dbMs=[],
                         queryErrors=count, publications=[]) for i, count in enumerate([2, None, 0])]
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                metrics.summary(path)
            self.assertEqual([json.loads(line)["errors"] for line in out.getvalue().splitlines()],
                             [2, None, 0])

    def test_late_log_partial_line_and_replacement(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "dashboard-timing.log"
            cursor, block = metrics.read_lines(path, None)
            path.write_bytes(b"Dashboard query failed\nDashboard query ms 1.")
            cursor, block = metrics.read_lines(path, cursor)
            self.assertEqual(block, b"Dashboard query failed\n")
            with path.open("ab") as output:
                output.write(b"25\n")
            cursor, block = metrics.read_lines(path, cursor)
            self.assertEqual(block, b"Dashboard query ms 1.25\n")
            self.assertEqual(metrics.read_lines(path, cursor)[1], b"")
            path.rename(path.with_suffix(".old"))
            path.write_bytes(b"Dashboard publish total 12345 filtered 12345 hit 0\n")
            self.assertEqual(metrics.read_lines(path, cursor)[1], path.read_bytes())
            self.assertEqual(metrics.read_lines(path, None)[1], b"")


if __name__ == "__main__":
    unittest.main()
