import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from syslog_analyzer.__main__ import main
from syslog_analyzer.analyzer import analyze_paths


class AllowlistTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.log = self.directory / "syslog"
        self.lines = [
            "Jan  1 00:00:00 host app: error ignore-me",
            "Jan  1 00:00:01 host sshd: Failed password ignore-me",
            "Jan  1 00:00:02 host app: error keep-me",
            "Jan  1 00:00:03 host sshd: Failed password keep-me",
        ]
        self.log.write_text("\n".join(self.lines) + "\n", encoding="utf-8")

    def test_init_command_creates_default_and_preserves_existing_file(self):
        env = os.environ.copy()
        env["HOME"] = str(self.directory)
        command = [sys.executable, "-m", "syslog_analyzer", "--allowlist-init"]
        result = subprocess.run(command, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        path = self.directory / ".config/syslog-analyzer/allowlist.conf"
        self.assertIn("one regex per line", path.read_text(encoding="utf-8"))
        path.write_text("my pattern\n", encoding="utf-8")
        result = subprocess.run(command, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(path.read_text(encoding="utf-8"), "my pattern\n")
        self.assertEqual(list(self.directory.glob("syslog-analyzer-*")), [])

    def test_custom_init_does_not_scan(self):
        path = self.directory / "custom" / "allowlist"
        with patch("syslog_analyzer.__main__.analyze_paths") as analyze, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--allowlist-init", "--allowlist", str(path)]), 0)
        analyze.assert_not_called()
        self.assertTrue(path.is_file())

    def test_default_and_custom_allowlists_apply_to_cli(self):
        default = self.directory / "default"
        custom = self.directory / "custom"
        default.write_text("IGNORE-ME\n", encoding="utf-8")
        custom.write_text("keep-me\n", encoding="utf-8")
        with patch("syslog_analyzer.allowlist.DEFAULT_ALLOWLIST_PATH", default), \
             patch("syslog_analyzer.__main__._write_run_log", return_value=Path("/var/log/run")), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["--json", "--no-rotated", str(self.log)]), 2)
            self.assertNotIn("ignore-me", output.getvalue())
            self.assertIn("keep-me", output.getvalue())
            output.seek(0)
            output.truncate()
            self.assertEqual(main(["--json", "--no-rotated", "--allowlist", str(custom), str(self.log)]), 2)
            self.assertIn("ignore-me", output.getvalue())
            self.assertNotIn("keep-me", output.getvalue())
            json.loads(output.getvalue())

    def test_allowlist_applies_to_files_and_journal_without_changing_counts(self):
        for source in (self.log, "journal"):
            with self.subTest(source=source), \
                 patch("syslog_analyzer.analyzer.read_journal_lines", return_value=self.lines):
                report = analyze_paths([source], allowlist=["IGNORE-ME"], gap_threshold=0)
                self.assertEqual(report.total_lines, 4)
                self.assertTrue(report.serious)
                self.assertTrue(report.security)
                for match in report.serious + report.security:
                    self.assertIn("keep-me", match.line)

    def test_suppressed_lines_still_contribute_to_gap_detection(self):
        self.log.write_text(
            "Jan  1 00:00:00 host app: error ignore-me\n"
            "Jan  1 00:10:00 host app: error keep-me\n",
            encoding="utf-8",
        )
        report = analyze_paths([self.log], allowlist=["ignore-me"])
        self.assertEqual(len(report.gaps), 1)
        self.assertEqual(report.gaps[0].duration_seconds, 600)

    def test_missing_custom_file_and_invalid_regex_are_errors(self):
        path = self.directory / "missing"
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit) as exc:
                main(["--allowlist", str(path)])
        self.assertNotEqual(exc.exception.code, 0)
        self.assertIn("allowlist file", stderr.getvalue())
        path.write_text("[\n", encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit) as exc:
                main(["--allowlist", str(path)])
        self.assertNotEqual(exc.exception.code, 0)
        self.assertIn("invalid regex", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
