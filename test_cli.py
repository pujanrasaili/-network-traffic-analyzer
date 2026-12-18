import io
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch

import analyzer


class TestCommandLine(unittest.TestCase):

    @patch("analyzer.start_sniffing")
    def test_default_arguments(self, capture):
        analyzer.main([])

        capture.assert_called_once_with(
            interface=None, count=None, timeout=None
        )

    @patch("analyzer.start_sniffing")
    def test_custom_arguments(self, capture):
        analyzer.main([
            "--interface", "Ethernet",
            "--count", "100",
            "--timeout", "30"
        ])

        capture.assert_called_once_with(
            interface="Ethernet", count=100, timeout=30
        )

    @patch("analyzer.start_sniffing")
    def test_custom_log_file(self, capture):
        with patch.object(analyzer, "LOG_FILE", "original.csv"):
            analyzer.main(["--log-file", "custom.csv"])
            self.assertEqual(analyzer.LOG_FILE, "custom.csv")

    @patch("analyzer.start_sniffing")
    def test_invalid_count(self, capture):
        for value in ("0", "-1", "abc"):
            with self.subTest(value=value):
                with redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        analyzer.main(["--count", value])

        capture.assert_not_called()

    @patch("analyzer.start_sniffing")
    def test_invalid_timeout(self, capture):
        for value in ("0", "-5", "abc"):
            with self.subTest(value=value):
                with redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        analyzer.main(["--timeout", value])

        capture.assert_not_called()

    @patch("analyzer.setup_log")
    @patch("analyzer.scapy.sniff")
    def test_capture_options_forwarded(self, sniff, setup):
        with redirect_stdout(io.StringIO()):
            analyzer.start_sniffing(
                interface="Ethernet",
                count=10,
                timeout=5
            )

        sniff.assert_called_once_with(
            prn=analyzer.process_packet,
            store=False,
            iface="Ethernet",
            count=10,
            timeout=5
        )

    @patch("analyzer.start_sniffing")
    def test_help_does_not_start_capture(self, capture):
        with redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as result:
                analyzer.main(["--help"])

        self.assertEqual(result.exception.code, 0)
        capture.assert_not_called()


if __name__ == "__main__":
    unittest.main()
