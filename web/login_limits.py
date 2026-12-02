"""PostgreSQL login throttling, shared by every web process."""

import hashlib


ACCOUNT_LIMIT = 5
IP_LIMIT = 20
WINDOW_SECONDS = 60


def ensure_schema(conn):
    with conn.cursor() as cur:
        # Serialize first-time DDL if more than one web worker starts together.
        cur.execute("SELECT pg_advisory_xact_lock(1280264014, 0)")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS login_rate_limits (
                bucket TEXT NOT NULL,
                key_hash BYTEA NOT NULL,
                failures TIMESTAMPTZ[] NOT NULL,
                expires_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY (bucket, key_hash)
            )
        """)
        # The previous policy imposed a fixed five-minute ban. Keep its failure
        # history but derive limits from the active rolling window on each check.
        cur.execute("ALTER TABLE login_rate_limits DROP COLUMN IF EXISTS locked_until")
        cur.execute("""
            CREATE INDEX IF NOT EXISTS login_rate_limits_expiry
            ON login_rate_limits (expires_at)
        """)


def _digest(value):
    # A fixed-size key also handles long or unregistered usernames.
    return hashlib.sha256(value.encode("utf-8")).digest()


def _retry_after(cur):
    row = cur.fetchone()
    return row["retry_after"] if isinstance(row, dict) else row[0]


def lock_attempt(cur, ip, username):
    """Lock both buckets and return the time until both allow another check."""
    ip_key, account_key = _digest(ip), _digest(username)
    # Always take the IP lock first. A 32-bit collision serializes extra
    # requests, but bucket state is keyed by the full 256-bit digest.
    for namespace, key in ((1280264015, ip_key), (1280264016, account_key)):
        cur.execute("SELECT pg_advisory_xact_lock(%s, %s)",
                    (namespace, int.from_bytes(key[:4], "big", signed=True)))
    # A fresh statement's timestamp includes time spent waiting for either lock.
    cur.execute("""
        WITH limits(bucket, key_hash, threshold) AS (
            VALUES ('ip', %s, %s), ('account', %s, %s)
        )
        SELECT COALESCE(CEIL(EXTRACT(EPOCH FROM
            MAX(hit.t) + make_interval(secs => %s) - statement_timestamp())), 0)::int
            AS retry_after
        FROM limits JOIN login_rate_limits USING (bucket, key_hash)
        CROSS JOIN LATERAL (
            SELECT t FROM unnest(failures) AS f(t)
            WHERE t > statement_timestamp() - make_interval(secs => %s)
            ORDER BY t DESC OFFSET (limits.threshold - 1) LIMIT 1
        ) AS hit
    """, (ip_key, IP_LIMIT, account_key, ACCOUNT_LIMIT, WINDOW_SECONDS, WINDOW_SECONDS))
    return _retry_after(cur)


def record_failure(cur, ip, username):
    """Record both failures after lock_attempt allowed this transaction."""
    cur.execute("""
        WITH keys(bucket, key_hash) AS (
            VALUES ('ip', %s), ('account', %s)
        ), recent AS (
            SELECT k.bucket, k.key_hash,
                   ARRAY(SELECT t FROM unnest(l.failures) AS t
                         WHERE t > statement_timestamp() - make_interval(secs => %s))
                   || ARRAY[statement_timestamp()] AS failures
            FROM keys k LEFT JOIN login_rate_limits l USING (bucket, key_hash)
        )
        INSERT INTO login_rate_limits (bucket, key_hash, failures, expires_at)
        SELECT bucket, key_hash, failures, statement_timestamp() + make_interval(secs => %s)
        FROM recent
        ON CONFLICT (bucket, key_hash) DO UPDATE SET
            failures = EXCLUDED.failures, expires_at = EXCLUDED.expires_at
    """, (_digest(ip), _digest(username), WINDOW_SECONDS, WINDOW_SECONDS))
    # Reclaim abandoned keys in bounded batches after all counter updates.
    # Concurrent requests keep their updated rows locked until commit.
    cur.execute("""
        WITH expired AS (
            SELECT bucket, key_hash FROM login_rate_limits
            WHERE expires_at <= statement_timestamp()
            ORDER BY expires_at LIMIT 16 FOR UPDATE SKIP LOCKED
        )
        DELETE FROM login_rate_limits l USING expired
        WHERE l.bucket = expired.bucket AND l.key_hash = expired.key_hash
    """)
    # This failure was admitted, even if it just filled a bucket.
    return 0


if __name__ == "__main__":
    import argparse
    from app import get_db

    parser = argparse.ArgumentParser()
    parser.add_argument("--reset-for-lab", action="store_true",
                        help="Start a fresh counting window for the single-service classroom demo.")
    args = parser.parse_args()
    conn = get_db()
    try:
        with conn:
            ensure_schema(conn)
            if args.reset_for_lab:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM login_rate_limits")
    finally:
        conn.close()
