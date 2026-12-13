"""TrustVault - secure document sharing. Every authorisation decision lives in this file."""
import hashlib, io, mimetypes, os, re, secrets, sqlite3, sys, uuid, zipfile
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

MAX_BYTES = 5 * 1024 * 1024
LEVELS = ("view", "download")
USERNAME_RE = re.compile(r"^[a-z0-9_]{3,32}$")
INLINE_OK = {"application/pdf", "image/png", "image/jpeg", "image/gif", "text/plain"}
GENESIS = "0" * 64
MAX_FAILS, LOCK_MINUTES = 5, 10

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')));
CREATE TABLE IF NOT EXISTS documents(
  id TEXT PRIMARY KEY,
  owner_id INTEGER NOT NULL REFERENCES users(id),
  filename TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL,
  content BLOB, created_at TEXT NOT NULL, deleted INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS shares(
  doc_id TEXT NOT NULL REFERENCES documents(id),
  user_id INTEGER NOT NULL REFERENCES users(id),
  level TEXT NOT NULL CHECK(level IN ('view','download')),
  PRIMARY KEY(doc_id, user_id));
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, actor_id INTEGER, actor TEXT NOT NULL,
  action TEXT NOT NULL, doc_id TEXT, doc_owner_id INTEGER, detail TEXT NOT NULL DEFAULT '',
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


def create_app(config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DATABASE_PATH=os.environ.get("DATABASE_PATH", "trustvault.db"),
        MAX_CONTENT_LENGTH=MAX_BYTES + 4096,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE") == "1",
    )
    if config:
        app.config.update(config)
    with sqlite3.connect(app.config["DATABASE_PATH"]) as c:
        c.executescript(SCHEMA)

    # ---------- db / transactions ----------
    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE_PATH"], isolation_level=None)
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(_):
        c = g.pop("db", None)
        if c:
            c.close()

    @contextmanager
    def tx():
        c = db()
        c.execute("BEGIN IMMEDIATE")  # serialises writers so the hash chain cannot fork
        try:
            yield c
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise

    # ---------- audit (hash-chained, append-only) ----------
    def entry_hash(prev, ts, actor_id, actor, action, doc_id, owner_id, detail):
        raw = "|".join(str(x) for x in (prev, ts, actor_id, actor, action, doc_id, owner_id, detail))
        return hashlib.sha256(raw.encode()).hexdigest()

    def audit(c, action, user=None, doc_id=None, owner_id=None, detail="", actor_name=None):
        """Must be called inside tx(), so the action and its log entry commit together."""
        row = c.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else GENESIS
        ts = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        aid = user["id"] if user else None
        name = user["username"] if user else (actor_name or "anonymous")
        h = entry_hash(prev, ts, aid, name, action, doc_id, owner_id, detail)
        c.execute("INSERT INTO audit(ts,actor_id,actor,action,doc_id,doc_owner_id,detail,prev_hash,hash)"
                  " VALUES(?,?,?,?,?,?,?,?,?)", (ts, aid, name, action, doc_id, owner_id, detail, prev, h))

    def verify_chain():
        prev = GENESIS
        for r in db().execute("SELECT * FROM audit ORDER BY id"):
            expect = entry_hash(prev, r["ts"], r["actor_id"], r["actor"], r["action"],
                                r["doc_id"], r["doc_owner_id"], r["detail"])
            if r["prev_hash"] != prev or r["hash"] != expect:
                return False, r["id"]
            prev = r["hash"]
        return True, None

    # ---------- auth helpers ----------
    def current_user():
        if "uc" not in g:
            uid = session.get("uid")
            g.uc = db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() if uid else None
        return g.uc  # role is re-read from DB on every request, never trusted from the cookie

    def login_required(f):
        from functools import wraps
        @wraps(f)
        def w(*a, **k):
            if not current_user():
                return redirect(url_for("login"))
            return f(*a, **k)
        return w

    @app.before_request
    def csrf_check():
        if request.method == "POST":
            tok = session.get("csrf")
            if not tok or not secrets.compare_digest(tok, request.form.get("csrf", "")):
                abort(400, "bad CSRF token")

    @app.context_processor
    def inject():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        return {"csrf": session["csrf"], "me": current_user()}

    @app.after_request
    def headers(r):
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["X-Frame-Options"] = "DENY"
        r.headers["Cache-Control"] = "no-store"
        return r

    # ---------- THE authorisation decision ----------
    def access_for(doc_id):
        """Returns (doc, level). level: owner | download | view | admin | None.
        Read fresh from the database on every request, so revoke is instant."""
        u = current_user()
        doc = db().execute("SELECT * FROM documents WHERE id=? AND deleted=0", (doc_id,)).fetchone()
        if not doc:
            return None, None
        if u["id"] == doc["owner_id"]:
            return doc, "owner"
        s = db().execute("SELECT level FROM shares WHERE doc_id=? AND user_id=?", (doc_id, u["id"])).fetchone()
        if s:
            return doc, s["level"]
        return doc, ("admin" if u["role"] == "admin" else None)

    CAN_VIEW = {"owner", "view", "download"}
    CAN_DOWNLOAD = {"owner", "download"}
    CAN_MANAGE = {"owner", "admin"}  # share / revoke / delete / read doc audit

    def require(doc_id, allowed, action):
        doc, level = access_for(doc_id)
        if doc is not None and level in allowed:
            return doc, level
        with tx() as c:  # denied attempts are logged too
            audit(c, "denied_" + action, current_user(), doc_id[:64],
                  doc["owner_id"] if doc else None, f"level={level}")
        # unrelated users get 404 (existence is not revealed); known-but-insufficient gets 403
        abort(403 if level else 404)

    # ---------- accounts ----------
    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            name = request.form.get("username", "").strip().lower()
            pw = request.form.get("password", "")
            if not USERNAME_RE.match(name) or len(pw) < 8:
                flash("Username: 3-32 letters/digits/_. Password: min 8 characters.")
            else:
                try:
                    with tx() as c:
                        cur = c.execute("INSERT INTO users(username,password_hash) VALUES(?,?)",
                                        (name, generate_password_hash(pw)))
                        audit(c, "register", {"id": cur.lastrowid, "username": name})
                    flash("Account created. Please log in.")
                    return redirect(url_for("login"))
                except sqlite3.IntegrityError:
                    flash("That username is taken.")
        return render_template("auth.html", title="Sign up")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            name = request.form.get("username", "").strip().lower()
            cutoff = (datetime.now(timezone.utc) - timedelta(minutes=LOCK_MINUTES)).isoformat(timespec="microseconds")
            fails = db().execute(
                "SELECT COUNT(*) FROM audit WHERE action='login_failed' AND actor=? AND ts>? AND id>"
                "COALESCE((SELECT MAX(id) FROM audit WHERE action='login' AND actor=?),0)",
                (name[:32], cutoff, name[:32])).fetchone()[0]
            if fails >= MAX_FAILS:
                with tx() as c:
                    audit(c, "login_blocked", None, detail=f"username={name[:32]}", actor_name=name[:32] or "anonymous")
                flash(f"Too many failed attempts. Try again in {LOCK_MINUTES} minutes.")
                return render_template("auth.html", title="Log in"), 429
            u = db().execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
            ok = bool(u) and check_password_hash(u["password_hash"], request.form.get("password", ""))
            with tx() as c:
                if ok:
                    audit(c, "login", u)
                else:
                    audit(c, "login_failed", None, detail=f"username={name[:32]}", actor_name=name[:32] or "anonymous")
            if ok:
                session.clear()  # prevents session fixation
                session["uid"] = u["id"]
                return redirect(url_for("index"))
            flash("Wrong username or password.")
        return render_template("auth.html", title="Log in")

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect(url_for("login"))

    # ---------- documents ----------
    @app.route("/")
    @login_required
    def index():
        u = current_user()
        owned = db().execute("SELECT * FROM documents WHERE owner_id=? AND deleted=0 ORDER BY created_at DESC", (u["id"],)).fetchall()
        shared = db().execute(
            "SELECT d.*, s.level, o.username AS owner FROM shares s JOIN documents d ON d.id=s.doc_id "
            "JOIN users o ON o.id=d.owner_id WHERE s.user_id=? AND d.deleted=0", (u["id"],)).fetchall()
        return render_template("index.html", owned=owned, shared=shared)

    @app.route("/upload", methods=["POST"])
    @login_required
    def upload():
        f = request.files.get("file")
        data = f.read(MAX_BYTES + 1) if f else b""
        if not f or not f.filename or not data:
            flash("Choose a non-empty file.")
            return redirect(url_for("index"))
        if len(data) > MAX_BYTES:
            flash("File too large (max 5 MB).")
            return redirect(url_for("index"))
        u = current_user()
        doc_id = uuid.uuid4().hex  # unguessable, but authorisation never relies on that
        name = re.sub(r"[^\w.\- ]", "_", os.path.basename(f.filename))[:200] or "file"
        with tx() as c:
            c.execute("INSERT INTO documents(id,owner_id,filename,mime,size,content,created_at) VALUES(?,?,?,?,?,?,?)",
                      (doc_id, u["id"], name, f.mimetype or "application/octet-stream", len(data), data,
                       datetime.now(timezone.utc).isoformat()))
            audit(c, "upload", u, doc_id, u["id"], name)
        flash("Uploaded. It is private until you share it.")
        return redirect(url_for("doc_page", doc_id=doc_id))

    @app.route("/docs/<doc_id>")
    @login_required
    def doc_page(doc_id):
        doc, level = require(doc_id, CAN_VIEW | CAN_MANAGE, "open")
        shares = []
        if level in CAN_MANAGE:
            shares = db().execute("SELECT u.username, s.level FROM shares s JOIN users u ON u.id=s.user_id "
                                  "WHERE s.doc_id=? ORDER BY u.username", (doc_id,)).fetchall()
        return render_template("doc.html", doc=doc, level=level, shares=shares,
                               can_view=level in CAN_VIEW, can_dl=level in CAN_DOWNLOAD,
                               can_manage=level in CAN_MANAGE)

    W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"

    def docx_paragraphs(data):
        """Text-only extraction; output is HTML-escaped by Jinja, so no script can run."""
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            if z.getinfo("word/document.xml").file_size > 10 * 1024 * 1024:
                raise ValueError("too large")
            root = ET.fromstring(z.read("word/document.xml"))
        paras = []
        for p in root.iter(W + "p"):
            text = ""
            for el in p.iter():
                if el.tag == W + "t":
                    text += el.text or ""
                elif el.tag == W + "tab":
                    text += "    "
                elif el.tag == W + "br":
                    text += "\n"
            paras.append(text)
        return paras

    def send(doc, action, user, inline):
        name = doc["filename"]
        guessed = mimetypes.guess_type(name)[0] or "application/octet-stream"
        is_docx = name.lower().endswith(".docx")
        paras = None
        if inline and is_docx:
            try:
                paras = docx_paragraphs(doc["content"])
            except Exception:
                abort(422, "This .docx cannot be previewed.")
        with tx() as c:
            audit(c, action, user, doc["id"], doc["owner_id"], name)
        if paras is not None:
            r = app.make_response(render_template("docx_view.html", name=name, paras=paras))
            r.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
            return r
        safe = inline and guessed in INLINE_OK
        r = send_file(io.BytesIO(doc["content"]), mimetype=guessed if safe or not inline else "application/octet-stream",
                      as_attachment=not safe, download_name=name)
        if not safe:
            r.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        return r

    @app.route("/docs/<doc_id>/view")
    @login_required
    def view_doc(doc_id):
        doc, _ = require(doc_id, CAN_VIEW, "view")
        return send(doc, "view", current_user(), inline=True)

    @app.route("/docs/<doc_id>/download")
    @login_required
    def download_doc(doc_id):
        doc, _ = require(doc_id, CAN_DOWNLOAD, "download")
        return send(doc, "download", current_user(), inline=False)

    @app.route("/docs/<doc_id>/share", methods=["POST"])
    @login_required
    def share(doc_id):
        doc, _ = require(doc_id, CAN_MANAGE, "share")
        target = request.form.get("username", "").strip().lower()
        level = request.form.get("level")
        t = db().execute("SELECT * FROM users WHERE username=?", (target,)).fetchone()
        if level not in LEVELS or not t or t["id"] == doc["owner_id"]:
            flash("Pick an existing user (not the owner) and a level: view or download.")
        else:
            with tx() as c:
                c.execute("INSERT INTO shares(doc_id,user_id,level) VALUES(?,?,?) "
                          "ON CONFLICT(doc_id,user_id) DO UPDATE SET level=excluded.level",
                          (doc_id, t["id"], level))
                audit(c, "share", current_user(), doc_id, doc["owner_id"], f"{t['username']}:{level}")
            flash(f"Shared with {t['username']} ({level}).")
        return redirect(url_for("doc_page", doc_id=doc_id))

    @app.route("/docs/<doc_id>/revoke", methods=["POST"])
    @login_required
    def revoke(doc_id):
        doc, _ = require(doc_id, CAN_MANAGE, "revoke")
        t = db().execute("SELECT * FROM users WHERE username=?", (request.form.get("username", "").lower(),)).fetchone()
        with tx() as c:
            n = c.execute("DELETE FROM shares WHERE doc_id=? AND user_id=?", (doc_id, t["id"] if t else -1)).rowcount
            if n:
                audit(c, "revoke", current_user(), doc_id, doc["owner_id"], t["username"])
        flash("Access revoked." if n else "That user had no access.")
        return redirect(url_for("doc_page", doc_id=doc_id))

    @app.route("/docs/<doc_id>/delete", methods=["POST"])
    @login_required
    def delete(doc_id):
        doc, _ = require(doc_id, CAN_MANAGE, "delete")
        with tx() as c:
            c.execute("UPDATE documents SET deleted=1, content=NULL WHERE id=?", (doc_id,))
            c.execute("DELETE FROM shares WHERE doc_id=?", (doc_id,))
            audit(c, "delete", current_user(), doc_id, doc["owner_id"], doc["filename"])
        flash("Document deleted.")
        return redirect(url_for("index"))

    # ---------- audit viewing (read-only; no write route exists) ----------
    @app.route("/audit")
    @login_required
    def audit_view():
        u = current_user()
        where, args = [], []
        if u["role"] != "admin":
            where.append("doc_owner_id=?")  # owners only ever see rows about their own documents
            args.append(u["id"])
        doc = request.args.get("doc", "").strip()
        if doc:
            where.append("doc_id=?")
            args.append(doc)
        q = "SELECT * FROM audit" + (" WHERE " + " AND ".join(where) if where else "")
        rows = db().execute(q + " ORDER BY id DESC LIMIT 500", args).fetchall()
        ok, bad = verify_chain() if u["role"] == "admin" else (None, None)
        return render_template("audit.html", rows=rows, ok=ok, bad=bad, doc=doc)

    # ---------- friendly errors (wording deliberately does not reveal whether a document exists) ----------
    MESSAGES = {
        400: "Bad request. Your session may have expired - reload the page and try again.",
        403: "Your access level does not allow this action.",
        404: "Not found, or you no longer have access to this document.",
        413: "That file is too large (max 5 MB).",
        422: "This file cannot be previewed.",
    }

    def friendly(e):
        code = getattr(e, "code", 500)
        return render_template("error.html", code=code, msg=MESSAGES.get(code, "Something went wrong.")), code

    for _code in MESSAGES:
        app.register_error_handler(_code, friendly)

    @app.template_filter("filesize")
    def filesize(n):
        return f"{n} B" if n < 1024 else f"{n / 1024:.1f} KB" if n < 1048576 else f"{n / 1048576:.1f} MB"

    app.verify_chain = verify_chain
    return app


app = create_app()

if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "make-admin":
        with sqlite3.connect(app.config["DATABASE_PATH"]) as c:
            n = c.execute("UPDATE users SET role='admin' WHERE username=?", (sys.argv[2].lower(),)).rowcount
        print("admin set" if n else "no such user")
    else:
        app.run(debug=False)
