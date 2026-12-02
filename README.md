# NotesApp

A small grades application used throughout the Computer Security course. Teachers
record grades and comments for their classes, students read their own grades, and an
admin manages users and classes.

## Name
Liu Yunfei 2023905324

## Run it

You need Docker with the Compose plugin.

```
git clone git@github.com:KristenPire/NoteApp.git notesapp
cd notesapp
```

For a fresh checkout with a new database, create the required secrets once:

```bash
python3 - <<'PY'
import base64
import os
import secrets

values = {
    name: secrets.token_hex(32)
    for name in ("POSTGRES_PASSWORD", "SECRET_KEY", "JWT_SECRET")
}
values.update({
    name: base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    for name in ("COMMENT_KEY", "EXPORT_HMAC_KEY")
})
fd = os.open(".env", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as env:
    env.writelines(f"{name}={value}\n" for name, value in values.items())
PY
docker compose up -d --build
```

The generator refuses to overwrite an existing `.env`. Keep existing keys when
updating a checkout; changing the comment key prevents decryption of existing
comments. `.env` is ignored by Git and should remain private.

The first start builds the image, launches PostgreSQL, and loads the seed data
automatically. When it is ready, open:

```
http://localhost:8080
```

## Test accounts

| Role    | Username      | Password   |
|---------|---------------|------------|
| Student | `alice`       | `alicepw`  |
| Teacher | `prof.turing` | `teach123` |
| Admin   | `admin`       | `admin123` |

(There are ~30 students in total; each student's password is their username + `pw`,
e.g. `bob` / `bobpw`.)

## Stack

- Python 3.11 + Flask (server-rendered Jinja2 pages and a small JSON API)
- PostgreSQL 15
- Docker Compose (`web` and `db` services)

## Login rate limiting

Login tracks failed attempts independently per IP address and per account name in
a rolling 60-second window. Five failed checks for one account or 20 for one IP
cause the **next** login to return HTTP 429 before checking its password. The
response includes the remaining seconds in `Retry-After`. The app records
`login blocked` in its log. Blocked requests do not extend the wait.
The single Web container clears only the login counters on startup so the class
can restart the exercise with `docker compose restart web`.

Direct HTTP uses the connection's peer address. The HTTPS Compose override enables
`TRUST_LOGIN_PROXY=1` only with the web port unpublished; Nginx overwrites
`X-Forwarded-For` with the client address. Leave this option disabled when the web
service is directly reachable.

## Runtime secrets and permissions

Compose requires all five keys in `.env`. PostgreSQL initializes its password
only for a new database: for an existing volume, use `docker compose exec db
psql -U notesapp -d notesapp`, run `\password notesapp`, and update
`POSTGRES_PASSWORD` in `.env` to match. Recreate both services with
`docker compose up -d --build --force-recreate db web`. Rotating `SECRET_KEY`
invalidates login sessions; sign in again. Preserve `COMMENT_KEY` to retain
access to stored comments and `EXPORT_HMAC_KEY` to verify existing exports.

The web process runs as `notesapp` (UID/GID 10001), with a dedicated log directory
and file using modes 0750 and 0640. The image no longer creates credential files
or sample user backups, and the web service has no host-project or Docker-socket
mounts. Check the running container:

```bash
docker compose exec web id
docker compose exec web stat -c '%a %U:%G %n' /var/log/notesapp /var/log/notesapp/app.log
docker compose exec web sh -c 'test ! -e /host && test ! -e /var/run/docker.sock && test ! -e /app/config.env && test ! -e /app/backups/users_backup.sql'
```

Source changes require rebuilding the image. Regression tests run from `/app`
inside the container and do not depend on a `/host` mount.

## Injection fixes (class 9)

Login binds the username with a SQL parameter and verifies the password separately
to preserve Argon2 support. Administrator ping passes an argument list directly to
`subprocess.run`, without a shell; `--` keeps the host from becoming a ping option.

Rebuild the application and verify the running instance from the project root:

```bash
docker compose up -d --build --no-deps web
python3 scripts/verify_injection.py
```

The verifier uses the seed Alice and administrator accounts, creates separate
in-memory cookie jars, and checks normal login, normal ping, rejected SQL injection,
and rejected command injection. It reads multiline `<pre>` output directly, so an
empty `sed` result cannot hide a failed check. All five checks must print `PASS`;
any failure exits with a nonzero status. Use `--base-url http://localhost:PORT` if
the app is served on another port. No cookie files are created.

## JWT signing key

The fresh-checkout generator above creates this key. To generate a replacement,
add the resulting line to the project-root `.env`:

```
python3 -c 'import secrets; print("JWT_SECRET=" + secrets.token_hex(32))'
```

This generates 256 random bits encoded as 64 hexadecimal characters. Keep the
value private and persistent across restarts; `.env` is ignored by Git. The app
requires at least 32 bytes and has no default signing key. Use a separate key
from `COMMENT_KEY`, `EXPORT_HMAC_KEY`, and `SECRET_KEY`.

After changing it, rebuild with `docker compose up -d --build --no-deps web`.
JWTs signed with the previous key will be rejected; log in again to get a new
token. Existing session cookies use the separate `SECRET_KEY`.

## Encrypted grade comments (lab 3)

The fresh-checkout generator creates `COMMENT_KEY` in the project-root `.env`.
For manual setup, add `COMMENT_KEY=<Base64 AES-256 key>`.
After installing the lab 3 dependencies, generate the key once with:

```
python3 -m venv lab/lab3/.venv
lab/lab3/.venv/bin/python -m pip install -r lab/lab3/requirements.txt
lab/lab3/.venv/bin/python -c 'import base64; from cryptography.hazmat.primitives.ciphers.aead import AESGCM; print(base64.b64encode(AESGCM.generate_key(bit_length=256)).decode())'
```

Keep this key to read existing comments after a restart. `.env` is ignored by Git.
Also configure the independent export signing key described below, then build and
start with `docker compose up -d --build`. Before serving requests, the
web container encrypts legacy comments in one transaction and verifies comments
that are already encrypted. Repeating migration does not re-encrypt them. An
invalid value or a wrong key rolls back migration and prevents startup.

The `notes.comment` TEXT column stores `gcm1:` followed by Base64-encoded nonce,
ciphertext, and authentication tag. Grade creation and updates encrypt comments;
student and teacher pages, the API, and CSV exports decrypt them in Flask.
Empty strings are encrypted and SQL NULL values remain NULL.

Manual migration and regression tests:

```
docker compose run --rm --no-deps web python migrate_comments.py
docker compose run --rm --no-deps web python -m unittest discover -s tests -v
```

Tests use a unique PostgreSQL schema that is removed afterwards and cover actual
SQL writes, page/API/CSV reads, migration rollback and repeatability, and GCM
authentication failures. Other teaching vulnerabilities remain part of the lab.

## Signed grades exports (HMAC-SHA256)

The fresh-checkout generator creates `EXPORT_HMAC_KEY` in the project-root `.env`.
For manual setup, add `EXPORT_HMAC_KEY=<Base64 32-byte random key>`. Generate a
new key once with the Python standard library:

```
python3 -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())'
```

Use a separate key from `COMMENT_KEY`, `SECRET_KEY`, and `JWT_SECRET`. Keep the
signing key private and preserve it across restarts; replacing it makes old exports
fail verification. Missing or malformed signing keys prevent startup.

Rebuild with `docker compose up -d --build`, then log in as a teacher. Each
**export CSV** download includes its original four columns and a final
`# HMAC-SHA256: <64 lowercase hex characters>` line. HMAC covers the exact UTF-8
CSV bytes before that line, including the header and CRLF line endings.

Use **Verify grades export** on the teacher page (or `/verify-export`) to upload a
file up to 5 MiB. An unchanged download shows **CHECK PASSED**; changing a grade,
comment, row, signature, encoding, or line ending shows **CHECK FAILED**. Unsigned
older exports must be exported again. The signature trailer is metadata, not a
grade row; CSV consumers should remove the final line before parsing grades.
Keep the original download for verification, since spreadsheet apps may rewrite
CSV formatting when saving.

Verification checks integrity under the current signing key, does not import
grades, and does not compare against the current database: an older unchanged
export can still pass. Only the check result is returned, never a newly computed
signature for uploaded content. The existing regression command above also covers
export signing, tampering, malformed files, and upload access controls.

## Reset

```
docker compose down -v   # wipes the database volume
docker compose up        # reloads the seed data
```

## Updating your fork

The course repository is sometimes updated. Your fork does **not** update by itself.
To pull the latest changes into your fork:

**Easiest (GitHub website):** open your fork, and if it says *"This branch is behind
KristenPire/NoteApp"*, click **Sync fork → Update branch**. Then, in your local clone:

```
git pull
```

**Command line (keeps your own commits):**

```
git remote add upstream https://github.com/KristenPire/NoteApp.git   # once
git fetch upstream
git merge upstream/main
git push
```

Then **rebuild**, because the app code is baked into the Docker image:

```
docker compose up --build
```

A plain `docker compose up` would keep running the old image.
