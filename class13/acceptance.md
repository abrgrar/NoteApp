# Class 13 — Login rate limiting

Local acceptance results, 2 December 2026.
[Course hand-in checklist](https://kristenpire.github.io/epita-security-labs/class13/count-the-tries/)

## Protected login

| Check | Observed result |
|---|---|
| Account limit | In a disposable database, one fixture account received the same invalid input 200 times within the window. Responses: 200 × 5 and 429 × 195. The password verifier ran exactly five times. |
| IP limit | With 19 recent failures seeded for an IP, the 20th failed check returned 200; request 21 returned 429. In a separate check, even a valid fixture login from an IP with 20 recent failures returned 429, without invoking the password verifier. |
| Normal login and expiry | Alice's valid login returned 302 before the test and 429 while limited. Bob's valid login from the same IP still returned 302 because only Alice's account had reached its limit. After actually waiting for the 60-second window to expire, Alice's valid login returned 302 again. |
| Logs and classroom reset | A synthetic limited request to the running app returned 429 with `Retry-After` and produced a matching `login blocked` entry. After restarting the Web service the counter table held zero rows, the login page returned 200, and the original 36 users and 63 grades remained. |

The trade-off: repeated failures aimed at someone else's account can temporarily stop that person from logging in even with the correct password.

## Pre-fix evidence

The worksheet reports a reference result of 147 tries on one account and four accounts accepting a shared password on its original dataset. No local pre-fix transcript, elapsed time, or successful-account count was available. Those two pre-fix hand-in entries remain unverified for this checkout. The measurements above are from the fixed app.

The full regression suite passed (76 tests), including independent account and IP limits, rolling expiry, concurrent requests, and client IP handling. To rerun it with the local database service available:

```sh
docker compose run --rm --no-deps -T web python -m unittest discover -s tests
```
