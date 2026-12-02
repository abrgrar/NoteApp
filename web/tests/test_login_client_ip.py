"""Login address handling without importing the database-backed application."""

import unittest

from flask import Flask

from login_client_ip import login_client_ip


class LoginClientIPTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)

    def resolve(self, peer="192.0.2.10", forwarded=None, trust=False, **headers):
        self.app.config["TRUST_LOGIN_PROXY"] = trust
        if forwarded is not None:
            headers["X-Forwarded-For"] = forwarded
        with self.app.test_request_context(
            "/login", headers=headers, environ_overrides={"REMOTE_ADDR": peer}
        ):
            return login_client_ip()

    def test_direct_requests_ignore_forwarding_headers(self):
        self.assertEqual(self.resolve(
            forwarded="203.0.113.8",
            **{"X-Real-IP": "203.0.113.9", "Forwarded": "for=203.0.113.10"},
        ), "192.0.2.10")

    def test_direct_addresses_are_canonical(self):
        for peer, expected in (
            ("2001:0db8:0:0:0:0:0:1", "2001:db8::1"),
            ("::ffff:192.0.2.10", "192.0.2.10"),
        ):
            with self.subTest(peer=peer):
                self.assertEqual(self.resolve(peer=peer), expected)

    def test_explicit_proxy_mode_accepts_a_single_canonical_address(self):
        for forwarded, expected in (
            ("203.0.113.8", "203.0.113.8"),
            ("2001:0db8:0:0:0:0:0:1", "2001:db8::1"),
            ("::ffff:203.0.113.8", "203.0.113.8"),
        ):
            with self.subTest(forwarded=forwarded):
                self.assertEqual(self.resolve(forwarded=forwarded, trust=True), expected)

    def test_invalid_or_multiple_forwarded_addresses_use_the_peer(self):
        for forwarded in (None, "", "bad-address", "203.0.113.8, 192.0.2.1",
                          "203.0.113.8:8080", "fe80::1%eth0"):
            with self.subTest(forwarded=forwarded):
                self.assertEqual(self.resolve(forwarded=forwarded, trust=True), "192.0.2.10")

    def test_invalid_peers_share_a_fixed_bucket(self):
        for peer in (None, "", "bad-address", "192.0.2.1:8080", "fe80::1%eth0"):
            with self.subTest(peer=peer):
                self.assertEqual(self.resolve(peer=peer), "unknown")

    def test_proxy_mode_requires_a_boolean_opt_in(self):
        for trust in (False, None, "1", "true", 1):
            with self.subTest(trust=trust):
                self.assertEqual(self.resolve(forwarded="203.0.113.8", trust=trust), "192.0.2.10")


if __name__ == "__main__":
    unittest.main()
