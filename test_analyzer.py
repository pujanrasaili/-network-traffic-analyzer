import csv
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether, ARP

import analyzer


class TestAnalyzer(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        original_dir = os.getcwd()
        os.chdir(self.temp_dir.name)
        self.addCleanup(os.chdir, original_dir)

        counter = patch.object(analyzer, "packet_count", 0)
        counter.start()
        self.addCleanup(counter.stop)

        analyzer.setup_log()

    def read_log(self):
        with open(analyzer.LOG_FILE, newline="") as file:
            return list(csv.reader(file))

    def process(self, packet):
        with redirect_stdout(io.StringIO()):
            analyzer.process_packet(packet)

    def test_tcp_protocol(self):
        packet = IP() / TCP()
        self.assertEqual(analyzer.get_protocol(packet)[0], "TCP")

    def test_udp_protocol(self):
        packet = IP() / UDP()
        self.assertEqual(analyzer.get_protocol(packet)[0], "UDP")

    def test_icmp_protocol(self):
        packet = IP() / ICMP()
        self.assertEqual(analyzer.get_protocol(packet)[0], "ICMP")

    def test_other_protocol(self):
        self.assertEqual(analyzer.get_protocol(IP())[0], "OTHER")

    def test_log_header(self):
        self.assertEqual(self.read_log()[0], [
            "Time", "Protocol", "Source IP", "Destination IP",
            "Source Port", "Dest Port", "Size"
        ])

    def test_log_header_not_duplicated(self):
        analyzer.setup_log()
        self.assertEqual(len(self.read_log()), 1)

    def test_tcp_packet_logging(self):
        packet = IP(
            src="192.0.2.1", dst="192.0.2.2"
        ) / TCP(sport=12345, dport=443)

        self.process(packet)

        self.assertEqual(analyzer.packet_count, 1)
        self.assertEqual(self.read_log()[1][1:], [
            "TCP", "192.0.2.1", "192.0.2.2",
            "12345", "443", str(len(packet))
        ])

    def test_udp_packet_logging(self):
        packet = IP() / UDP(sport=12345, dport=53)
        self.process(packet)

        row = self.read_log()[1]
        self.assertEqual(row[1], "UDP")
        self.assertEqual(row[4:6], ["12345", "53"])

    def test_icmp_has_no_ports(self):
        self.process(IP() / ICMP())
        self.assertEqual(self.read_log()[1][4:6], ["-", "-"])

    def test_non_ip_packet_ignored(self):
        self.process(Ether() / ARP())
        self.assertEqual(analyzer.packet_count, 0)
        self.assertEqual(len(self.read_log()), 1)

    def test_multiple_packets(self):
        self.process(IP() / TCP())
        self.process(IP() / UDP())
        self.process(IP() / ICMP())

        self.assertEqual(analyzer.packet_count, 3)
        self.assertEqual(len(self.read_log()), 4)


if __name__ == "__main__":
    unittest.main()
