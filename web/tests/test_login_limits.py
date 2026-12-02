"""Isolated PostgreSQL regressions for the course's rolling 60-second limits.

Near-threshold states are seeded directly. HTTP checks use a fixed synthetic
invalid input or a known-valid fixture account; they never guess credentials.
"""

import hashlib
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch

import app as notes_app
import login_limits
from test_comment_encryption import DatabaseTestCase


SYNTHETIC_ACCOUNT = "nonexistent-rate-limit-fixture"
SYNTHETIC_IP = "192.0.2.1"


class LoginLimitTests(DatabaseTestCase):
    def setUp(self):
        super().setUp()
        log_patch = patch.object(notes_app, "log")
        log_patch.start()
        self.addCleanup(log_patch.stop)

    def seed(self, bucket, key, ages):
        """Store fixture events whose ages are measured by the PostgreSQL clock."""
        self.execute("""
            INSERT INTO login_rate_limits (bucket, key_hash, failures, expires_at)
            VALUES (%s, %s,
                ARRAY(SELECT statement_timestamp() - make_interval(secs => age)
                      FROM unnest(%s::int[]) AS age),
                statement_timestamp() + INTERVAL '60 seconds')
        """, (bucket, hashlib.sha256(key.encode("utf-8")).digest(), list(ages)))

    def post_synthetic(self, ip=SYNTHETIC_IP):
        client = notes_app.app.test_client()
        response = client.post(
            "/login", data={"username": SYNTHETIC_ACCOUNT, "password": "fixture-invalid-input"},
            environ_overrides={"REMOTE_ADDR": ip},
        )
        return client, response

    def valid_login(self, ip=SYNTHETIC_IP):
        client = notes_app.app.test_client()
        response = client.post(
            "/login", data={"username": "alice", "password": "alicepw"},
            environ_overrides={"REMOTE_ADDR": ip},
        )
        return client, response

    def assert_rejected(self, client, response, status=200):
        self.assertEqual(response.status_code, status)
        with client.session_transaction() as session:
            self.assertNotIn("user_id", session)
            self.assertNotIn("token", session)
        if status == 429:
            retry_after = int(response.headers["Retry-After"])
            self.assertGreater(retry_after, 0)
            self.assertLessEqual(retry_after, 60)

    def limits(self):
        return self.execute(
            "SELECT bucket, key_hash, failures, expires_at "
            "FROM login_rate_limits ORDER BY bucket, key_hash", fetch=True,
        )

    def assert_bucket(self, bucket, failure_counts):
        counts = [len(row["failures"]) for row in self.limits() if row["bucket"] == bucket]
        self.assertEqual(sorted(counts), sorted(failure_counts))

    def test_fifth_account_failure_is_counted_and_the_next_request_is_blocked(self):
        self.seed("account", SYNTHETIC_ACCOUNT, [20, 15, 10, 5])
        client, response = self.post_synthetic()
        self.assert_rejected(client, response)
        self.assert_bucket("account", [5])
        self.assert_bucket("ip", [1])
        before = self.limits()
        client, response = self.post_synthetic()
        self.assert_rejected(client, response, 429)
        self.assertEqual(self.limits(), before)

    def test_twentieth_ip_failure_is_counted_and_the_next_request_is_blocked(self):
        self.seed("ip", SYNTHETIC_IP, range(19, 0, -1))
        client, response = self.post_synthetic()
        self.assert_rejected(client, response)
        self.assert_bucket("ip", [20])
        self.assert_bucket("account", [1])
        before = self.limits()
        client, response = self.post_synthetic()
        self.assert_rejected(client, response, 429)
        self.assertEqual(self.limits(), before)

    def test_account_limit_applies_across_ips_without_locking_other_accounts(self):
        self.seed("account", SYNTHETIC_ACCOUNT, [30, 20, 10, 5, 0])
        self.seed("ip", SYNTHETIC_IP, [10])
        before = self.limits()
        client, response = self.post_synthetic(ip="192.0.2.20")
        self.assert_rejected(client, response, 429)
        self.assertEqual(self.limits(), before)
        client, response = self.valid_login(ip="192.0.2.20")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.limits(), before)

    def test_ip_limit_applies_to_a_valid_account_but_other_ips_remain_available(self):
        self.seed("ip", SYNTHETIC_IP, [10] * 20)
        self.seed("account", "alice", [10])
        before = self.limits()
        client, response = self.valid_login()
        self.assert_rejected(client, response, 429)
        self.assertEqual(self.limits(), before)
        client, response = self.valid_login(ip="192.0.2.20")
        self.assertEqual(response.status_code, 302)
        with client.session_transaction() as session:
            self.assertEqual(session["user_id"], 6)
        self.assertEqual(self.limits(), before)

    def test_oldest_failure_expiry_reopens_window_before_last_failure_expires(self):
        self.seed("account", SYNTHETIC_ACCOUNT, [50, 40, 30, 20, 0])
        client, response = self.post_synthetic()
        self.assert_rejected(client, response, 429)
        self.assertLessEqual(int(response.headers["Retry-After"]), 10)
        self.execute("""
            UPDATE login_rate_limits
            SET failures = ARRAY(
                SELECT CASE WHEN event_no = 1
                            THEN statement_timestamp() - INTERVAL '61 seconds'
                            ELSE failure END
                FROM unnest(failures) WITH ORDINALITY AS event(failure, event_no)
            )
        """)
        client, response = self.post_synthetic()
        self.assert_rejected(client, response)
        self.assert_bucket("account", [5])
        self.assert_bucket("ip", [1])
        client, response = self.post_synthetic()
        self.assert_rejected(client, response, 429)
        self.assertLessEqual(int(response.headers["Retry-After"]), 20)

    def test_retry_after_waits_for_both_buckets_without_counting_a_blocked_request(self):
        self.seed("account", SYNTHETIC_ACCOUNT, [50, 40, 30, 20, 0])
        self.seed("ip", SYNTHETIC_IP, [30] * 20)
        before = self.limits()
        client, response = self.post_synthetic()
        self.assert_rejected(client, response, 429)
        retry_after = int(response.headers["Retry-After"])
        self.assertGreater(retry_after, 10)
        self.assertLessEqual(retry_after, 30)
        self.assertEqual(self.limits(), before)

    def test_expired_history_allows_valid_login_without_manual_reset(self):
        self.seed("account", "alice", [61] * 5)
        self.seed("ip", SYNTHETIC_IP, [61] * 20)
        client, response = self.valid_login()
        self.assertEqual(response.status_code, 302)
        with client.session_transaction() as session:
            self.assertEqual(session["user_id"], 6)
            self.assertEqual(session["role"], "student")
            self.assertIn("token", session)

    def test_successful_login_preserves_recent_failure_history(self):
        self.seed("account", "alice", [20, 10])
        self.seed("ip", SYNTHETIC_IP, [20, 10])
        before = self.limits()
        client, response = self.valid_login()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.limits(), before)

    def test_parallel_counter_transactions_respect_each_threshold(self):
        # Exercise only the counter API with synthetic events, not passwords.
        for mode in ("account", "ip", "both"):
            with self.subTest(mode=mode):
                self.execute("TRUNCATE login_rate_limits")
                if mode in ("account", "both"):
                    self.seed("account", SYNTHETIC_ACCOUNT, [10] * 4)
                if mode in ("ip", "both"):
                    self.seed("ip", SYNTHETIC_IP, [10] * 19)
                barrier = Barrier(2)

                def process_fixture_event(_):
                    conn = self.connect()
                    conn.autocommit = False
                    try:
                        barrier.wait(timeout=10)
                        with conn:
                            with conn.cursor() as cur:
                                retry_after = login_limits.lock_attempt(
                                    cur, SYNTHETIC_IP, SYNTHETIC_ACCOUNT
                                )
                                if retry_after:
                                    return "blocked"
                                login_limits.record_failure(cur, SYNTHETIC_IP, SYNTHETIC_ACCOUNT)
                                return "counted"
                    finally:
                        conn.close()

                with ThreadPoolExecutor(max_workers=2) as executor:
                    outcomes = list(executor.map(process_fixture_event, range(2)))
                self.assertEqual(sorted(outcomes), ["blocked", "counted"])
                self.assert_bucket("account", [1] if mode == "ip" else [5])
                self.assert_bucket("ip", [1] if mode == "account" else [20])
