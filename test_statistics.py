import io
import tempfile
import unittest
from pathlib import Path
from collections import Counter
from contextlib import redirect_stdout
from unittest.mock import patch

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6

import analyzer


class TestStatistics(unittest.TestCase):

    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)

        settings = {
            "LOG_FILE": str(Path(temp_dir.name) / "traffic.csv"),
            "packet_count": 0,
            "total_bytes": 0,
            "protocol_counts": Counter()
        }

        for name, value in settings.items():
            patcher = patch.object(analyzer, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

        analyzer.setup_log()

    def test_protocol_counts(self):
        packets = [
            IP() / TCP(),
            IPv6() / TCP(),
            IP() / UDP(),
            IP() / ICMP()
        ]

        with redirect_stdout(io.StringIO()):
            for packet in packets:
                analyzer.process_packet(packet)

        self.assertEqual(analyzer.packet_count, 4)
        self.assertEqual(analyzer.protocol_counts, {
            "TCP": 2, "UDP": 1, "ICMP": 1
        })

    def test_total_bytes(self):
        packets = [IP() / TCP(), IPv6() / UDP()]

        with redirect_stdout(io.StringIO()):
            for packet in packets:
                analyzer.process_packet(packet)

        self.assertEqual(
            analyzer.total_bytes,
            sum(len(packet) for packet in packets)
        )

    def test_reset_statistics(self):
        with redirect_stdout(io.StringIO()):
            analyzer.process_packet(IP() / TCP())

        analyzer.reset_statistics()

        self.assertEqual(analyzer.packet_count, 0)
        self.assertEqual(analyzer.total_bytes, 0)
        self.assertEqual(analyzer.protocol_counts, {})

    def test_summary_on_normal_return(self):
        output = io.StringIO()

        def mock_capture(prn, store):
            prn(IP() / TCP())

        with patch.object(
            analyzer.scapy, "sniff", side_effect=mock_capture
        ):
            with redirect_stdout(output):
                analyzer.start_sniffing()

        self.assertIn("Total IP packets: 1", output.getvalue())
        self.assertIn("TCP: 1", output.getvalue())

    def test_summary_on_interrupt(self):
        output = io.StringIO()

        with patch.object(
            analyzer.scapy, "sniff", side_effect=KeyboardInterrupt
        ):
            with redirect_stdout(output):
                analyzer.start_sniffing()

        self.assertIn("Capture Summary", output.getvalue())
        self.assertIn("Total IP packets: 0", output.getvalue())


if __name__ == "__main__":
    unittest.main()
