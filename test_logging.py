import csv
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import analyzer


class TestLogging(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.log_path = Path(self.temp_dir.name) / "custom" / "traffic.csv"

        log_patch = patch.object(
            analyzer, "LOG_FILE", str(self.log_path)
        )
        log_patch.start()
        self.addCleanup(log_patch.stop)

    def read_log(self):
        with self.log_path.open(encoding="utf-8", newline="") as file:
            return list(csv.reader(file))

    def test_create_custom_log_directory(self):
        analyzer.setup_log()
        self.assertTrue(self.log_path.is_file())
        self.assertEqual(len(self.read_log()), 1)

    def test_restore_empty_log_header(self):
        self.log_path.parent.mkdir(parents=True)
        self.log_path.touch()

        analyzer.setup_log()

        self.assertEqual(len(self.read_log()), 1)
        self.assertEqual(self.read_log()[0][0], "Time")

    def test_preserve_existing_log(self):
        analyzer.setup_log()

        row = [
            "12:00:00", "TCP", "192.0.2.1",
            "192.0.2.2", "12345", "443", "40"
        ]

        with self.log_path.open(
            "a", encoding="utf-8", newline=""
        ) as file:
            csv.writer(file).writerow(row)

        analyzer.setup_log()

        self.assertEqual(len(self.read_log()), 2)
        self.assertEqual(self.read_log()[1], row)


if __name__ == "__main__":
    unittest.main()
