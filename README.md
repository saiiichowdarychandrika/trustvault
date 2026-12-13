# TrustVault

Secure document sharing: private by default, per-document view/download permissions, instant revoke,
and a tamper-evident, append-only audit trail. Flask + SQLite (documents are stored in the DB, so one file holds all state).

## Run locally
```bash
python -m venv venv && source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
export SECRET_KEY=$(python -c "import secrets;print(secrets.token_hex(32))")
python app.py                                          # http://127.0.0.1:5000
python app.py make-admin <username>                    # promote a registered user to admin
python -m unittest discover -s tests -v                # run the security tests
```

## Deploy (PythonAnywhere free tier — persistent disk)
1. Upload/clone the repo, create a virtualenv, `pip install -r requirements.txt`.
2. Web tab -> add a Flask app; WSGI file: `from app import app as application`.
3. Set env vars in the WSGI file: `SECRET_KEY`, `DATABASE_PATH=/home/<you>/trustvault.db`, `SESSION_COOKIE_SECURE=1`.
4. Reload. (Render/Railway/Fly also work **only** with a persistent volume for `DATABASE_PATH`; otherwise data resets.)

## How access control works
One function, `access_for()` in `app.py`, reads ownership and the `shares` row from the DB on **every** request.
Revoke deletes the row, so the very next request is refused. Roles are re-read from the DB, never from the cookie.

| Level | open page | view | download | share/revoke/delete |
|---|---|---|---|---|
| owner | yes | yes | yes | yes |
| shared: download | yes | yes | yes | no |
| shared: view | yes | yes | no (403) | no |
| admin (not owner) | yes | no | no | yes + full audit |
| anyone else | 404 | 404 | 404 | 404 |

Audit: table `audit` with SQLite triggers that abort UPDATE/DELETE, plus a SHA-256 hash chain
(each row hashes the previous row) so offline edits are detected; admins see the chain status at `/audit`.
