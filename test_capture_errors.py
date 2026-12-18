import io
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch

from scapy.error import Scapy_Exception

import analyzer


class TestCaptureErrors(unittest.TestCase):

    @patch("analyzer.scapy.sniff")
    @patch("analyzer.setup_log", side_effect=PermissionError("Access denied"))
    def test_log_permission_error(self, setup, sniff):
        errors = io.StringIO()

        with redirect_stderr(errors):
            result = analyzer.start_sniffing()

        self.assertEqual(result, 1)
        self.assertIn("Unable to prepare log file", errors.getvalue())
        sniff.assert_not_called()

    @patch("analyzer.setup_log")
    def test_capture_failures(self, setup):
        failures = [
            PermissionError("Access denied"),
            ValueError("Invalid interface"),
            RuntimeError("Capture backend unavailable"),
            Scapy_Exception("Capture error")
        ]

        for error in failures:
            with self.subTest(error=type(error).__name__):
                output = io.StringIO()
                errors = io.StringIO()

                with patch.object(
                    analyzer.scapy, "sniff", side_effect=error
                ):
                    with redirect_stdout(output), redirect_stderr(errors):
                        result = analyzer.start_sniffing()

                self.assertEqual(result, 1)
                self.assertIn("Capture failed", errors.getvalue())
                self.assertIn("Capture Summary", output.getvalue())

    @patch("analyzer.setup_log")
    @patch("analyzer.scapy.sniff")
    def test_normal_exit_code(self, sniff, setup):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(analyzer.start_sniffing(), 0)

    @patch("analyzer.setup_log")
    @patch("analyzer.scapy.sniff", side_effect=KeyboardInterrupt)
    def test_interrupt_exit_code(self, sniff, setup):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(analyzer.start_sniffing(), 0)

    @patch("analyzer.start_sniffing", return_value=1)
    def test_cli_propagates_failure(self, capture):
        self.assertEqual(analyzer.main([]), 1)


if __name__ == "__main__":
    unittest.main()
