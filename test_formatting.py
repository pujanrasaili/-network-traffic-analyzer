import unittest

from analyzer import format_endpoint


class TestEndpointFormatting(unittest.TestCase):

    def test_ipv4_with_port(self):
        self.assertEqual(
            format_endpoint("192.0.2.1", 443),
            "192.0.2.1:443"
        )

    def test_ipv6_with_port(self):
        self.assertEqual(
            format_endpoint("2001:db8::1", 443),
            "[2001:db8::1]:443"
        )

    def test_ipv4_without_port(self):
        self.assertEqual(
            format_endpoint("192.0.2.1", "-"),
            "192.0.2.1"
        )

    def test_ipv6_without_port(self):
        self.assertEqual(
            format_endpoint("2001:db8::1", "-"),
            "2001:db8::1"
        )


if __name__ == "__main__":
    unittest.main()
