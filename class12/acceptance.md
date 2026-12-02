# Class 12 — Secrets and least privilege

Verified on the local NotesApp project on 2 December 2026.
[Course hand-in checklist](https://kristenpire.github.io/epita-security-labs/class12/secrets-permissions-docker/)

| Before the fix (Git evidence) | Finding |
|---|---|
| Deleted configuration | Commit `9f1e9fe` contains `web/config.py` with the old DB, JWT and session credentials. Commit `aac1eb6` removed the file. The old values are still available at that revision. |
| Database password copies | At `77d51e9` there were four occurrences in three tracked files: two in Compose, one in the Dockerfile and one in the Flask app. |
| Container user, file modes and mounts | The Dockerfile at that revision ran as root by default, created a mode-0666 config file and a mode-0777 backup. Compose mounted the host project and Docker socket. This is a source inspection of the old revision. |

| After the fix (local checks) | Result |
|---|---|
| Secret storage | All three running values differ from their historical values. The three historical literals have zero matches in the tracked working files. The local `.env` is ignored, untracked and mode 0600. The committed example contains five empty names. |
| Database rotation | The old DB password received `password authentication failed` on a TCP connection. The current credential succeeded on the same connection path. |
| User and log permissions | UID 10001, user `notesapp`. Log directory 0750 and log file 0640, owned by that user. An attempted file creation under `/app` received `Permission denied`. |
| Removed resources | All four paths were absent: `/app/config.env`, `/app/backups`, `/var/run/docker.sock`, and `/host`. |
| Still works | Using an isolated test schema in the running non-root container, the student saw a seeded grade (200), the teacher saved an update (302), and the student API returned the new grade and comment (200). The admin form returned 200 and received a real ping reply from 127.0.0.1. The test schema was removed. |

The original database volume was preserved. The comment encryption and export signing keys were retained so existing comments and exports remain usable.
