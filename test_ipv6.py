import csv
import io
import tempfile
import unittest
from pathlib import Path
from contextlib import redirect_stdout
from unittest.mock import patch

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import (
    IPv6, ICMPv6EchoRequest,
    IPv6ExtHdrHopByHop, IPv6ExtHdrFragment
)
from scapy.packet import Raw

import analyzer


class TestIPv6(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        log_path = Path(self.temp_dir.name) / "traffic.csv"

        log_patch = patch.object(
            analyzer, "LOG_FILE", str(log_path)
        )
        log_patch.start()
        self.addCleanup(log_patch.stop)

        counter = patch.object(analyzer, "packet_count", 0)
        counter.start()
        self.addCleanup(counter.stop)

        analyzer.setup_log()

    def process(self, packet):
        with redirect_stdout(io.StringIO()):
            analyzer.process_packet(packet)

        with open(
            analyzer.LOG_FILE, encoding="utf-8", newline=""
        ) as file:
            return list(csv.reader(file))[-1]

    def test_ipv6_tcp(self):
        packet = IPv6(
            src="2001:db8::1", dst="2001:db8::2"
        ) / TCP(sport=12345, dport=443)

        row = self.process(packet)

        self.assertEqual(row[1:], [
            "TCP", "2001:db8::1", "2001:db8::2",
            "12345", "443", str(len(packet))
        ])
        self.assertEqual(analyzer.packet_count, 1)

    def test_ipv6_udp(self):
        row = self.process(
            IPv6() / UDP(sport=12345, dport=53)
        )
        self.assertEqual(row[1], "UDP")
        self.assertEqual(row[4:6], ["12345", "53"])

    def test_icmpv6(self):
        row = self.process(IPv6() / ICMPv6EchoRequest())
        self.assertEqual(row[1], "ICMPv6")
        self.assertEqual(row[4:6], ["-", "-"])

    def test_ipv6_extension_header(self):
        packet = (
            IPv6()
            / IPv6ExtHdrHopByHop()
            / TCP(sport=12345, dport=80)
        )
        row = self.process(packet)
        self.assertEqual(row[1], "TCP")
        self.assertEqual(row[4:6], ["12345", "80"])

    def test_ipv6_non_initial_fragment(self):
        packet = (
            IPv6()
            / IPv6ExtHdrFragment(nh=6, offset=1)
            / Raw(b"fragment")
        )
        row = self.process(packet)
        self.assertEqual(row[1], "TCP")
        self.assertEqual(row[4:6], ["-", "-"])

    def test_outer_icmp_protocol(self):
        packet = (
            IP() / ICMP(type=3)
            / IP() / TCP()
        )
        row = self.process(packet)
        self.assertEqual(row[1], "ICMP")
        self.assertEqual(row[4:6], ["-", "-"])


if __name__ == "__main__":
    unittest.main()
