import socket
import unittest
from unittest.mock import patch

from netscope.core import resolve_host, tcp_check


class NetScopeCoreTests(unittest.TestCase):
    def test_resolve_rejects_empty_host(self):
        with self.assertRaises(ValueError):
            resolve_host("")

    def test_resolve_returns_unique_addresses(self):
        rows = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", 0)),
        ]
        with patch("netscope.core.socket.getaddrinfo", return_value=rows):
            self.assertEqual(resolve_host("example.test")["addresses"], ["192.0.2.10"])

    def test_tcp_check_rejects_invalid_port(self):
        with self.assertRaises(ValueError):
            tcp_check("127.0.0.1", 70000)

    def test_tcp_check_success(self):
        class FakeSocket:
            def __enter__(self): return self
            def __exit__(self, *args): return False
        with patch("netscope.core.socket.create_connection", return_value=FakeSocket()):
            result = tcp_check("127.0.0.1", 443)
        self.assertTrue(result["reachable"])
        self.assertIn("latency_ms", result)


if __name__ == "__main__":
    unittest.main()
