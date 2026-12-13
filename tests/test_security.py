"""Run: python -m unittest discover -s tests -v   (each test maps to a guarantee G1-G5)"""
import io, os, re, sqlite3, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import create_app


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        self.app = create_app({"DATABASE_PATH": self.tmp.name, "TESTING": True})
        self.clients = {}
        for n in ("alice", "bob", "mallory", "root"):
            self.client(n)
        with sqlite3.connect(self.tmp.name) as c:
            c.execute("UPDATE users SET role='admin' WHERE username='root'")

    def tearDown(self):
        os.unlink(self.tmp.name)

    def post(self, c, url, **data):
        with c.session_transaction() as s:
            s["csrf"] = "t"
        return c.post(url, data={"csrf": "t", **data})

    def client(self, name):
        c = self.app.test_client()
        self.post(c, "/register", username=name, password="password123")
        self.post(c, "/login", username=name, password="password123")
        self.clients[name] = c
        return c

    def upload(self, c, body=b"secret contents"):
        with c.session_transaction() as s:
            s["csrf"] = "t"
        r = c.post("/upload", data={"csrf": "t", "file": (io.BytesIO(body), "plan.txt")},
                   content_type="multipart/form-data")
        return r.headers["Location"].rsplit("/", 1)[1]

    def count(self, action):
        with sqlite3.connect(self.tmp.name) as c:
            return c.execute("SELECT COUNT(*) FROM audit WHERE action=?", (action,)).fetchone()[0]


class TestG1(Base):
    def test_unshared_doc_unreachable(self):
        a, b = self.clients["alice"], self.clients["bob"]
        d = self.upload(a)
        for path in (f"/docs/{d}", f"/docs/{d}/view", f"/docs/{d}/download"):
            self.assertEqual(b.get(path).status_code, 404, path)
        self.assertEqual(b.get("/docs/1/view").status_code, 404)           # guessed id
        self.assertEqual(b.get("/docs/" + "0" * 32 + "/download").status_code, 404)
        self.assertEqual(a.get(f"/docs/{d}/view").data, b"secret contents")

    def test_anonymous_refused(self):
        d = self.upload(self.clients["alice"])
        anon = self.app.test_client()
        for path in (f"/docs/{d}", f"/docs/{d}/view", f"/docs/{d}/download", "/", "/audit"):
            self.assertEqual(anon.get(path).status_code, 302, path)

    def test_csrf_required(self):
        r = self.clients["alice"].post("/upload", data={})
        self.assertEqual(r.status_code, 400)

    def test_password_is_hashed(self):
        with sqlite3.connect(self.tmp.name) as c:
            h = c.execute("SELECT password_hash FROM users WHERE username='alice'").fetchone()[0]
        self.assertNotIn("password123", h)


class TestFileTypes(Base):
    def make_docx(self, text):
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("word/document.xml",
                       '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                       f'<w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>')
        return buf.getvalue()

    def up(self, c, name, body):
        with c.session_transaction() as s:
            s["csrf"] = "t"
        r = c.post("/upload", data={"csrf": "t", "file": (io.BytesIO(body), name)},
                   content_type="multipart/form-data")
        return r.headers["Location"].rsplit("/", 1)[1]

    def test_txt_displays_inline(self):
        a = self.clients["alice"]
        d = self.up(a, "n.txt", b"hello")
        r = a.get(f"/docs/{d}/view")
        self.assertTrue(r.mimetype == "text/plain" and "attachment" not in r.headers.get("Content-Disposition", ""))

    def test_docx_preview_is_escaped_and_download_works(self):
        a = self.clients["alice"]
        d = self.up(a, "r.docx", self.make_docx("Hi &lt;script&gt;alert(1)&lt;/script&gt;"))
        r = a.get(f"/docs/{d}/view")
        self.assertEqual(r.status_code, 200)
        self.assertNotIn(b"<script>", r.data)
        self.assertIn(b"Hi", r.data)
        self.assertIn("attachment", a.get(f"/docs/{d}/download").headers["Content-Disposition"])

    def test_html_never_inline(self):
        a = self.clients["alice"]
        d = self.up(a, "x.html", b"<script>alert(1)</script>")
        self.assertIn("attachment", a.get(f"/docs/{d}/view").headers["Content-Disposition"])


class TestFeatures(Base):
    def test_friendly_404(self):
        d = self.upload(self.clients["alice"])
        r = self.clients["bob"].get(f"/docs/{d}")
        self.assertEqual(r.status_code, 404)
        self.assertIn(b"no longer have access", r.data)

    def test_login_lockout(self):
        c = self.app.test_client()
        for _ in range(5):
            self.assertEqual(self.post(c, "/login", username="alice", password="wrong").status_code, 200)
        r = self.post(c, "/login", username="alice", password="password123")  # correct pw, still blocked
        self.assertEqual(r.status_code, 429)
        self.assertEqual(c.get("/").status_code, 302)
        self.assertEqual(self.count("login_blocked"), 1)

    def test_doc_audit_filter_and_scope(self):
        a, b = self.clients["alice"], self.clients["bob"]
        d1, d2 = self.upload(a), self.upload(a)
        self.assertEqual(a.get(f"/audit?doc={d1}").data.count(b">upload</span>"), 1)
        self.assertNotIn(b">upload</span>", b.get(f"/audit?doc={d1}").data)  # bob cannot read alice's trail


class TestG2G3(Base):
    def test_levels_and_revoke(self):
        a, b = self.clients["alice"], self.clients["bob"]
        d = self.upload(a)
        self.post(a, f"/docs/{d}/share", username="bob", level="view")
        self.assertEqual(b.get(f"/docs/{d}/view").status_code, 200)
        self.assertEqual(b.get(f"/docs/{d}/download").status_code, 403)     # G3
        self.post(a, f"/docs/{d}/share", username="bob", level="download")
        self.assertEqual(b.get(f"/docs/{d}/download").status_code, 200)
        self.post(a, f"/docs/{d}/revoke", username="bob")                    # G2
        for path in (f"/docs/{d}", f"/docs/{d}/view", f"/docs/{d}/download"):
            self.assertEqual(b.get(path).status_code, 404, path)
        self.assertEqual(self.clients["bob"].get("/").status_code, 200)
        self.assertNotIn(b"plan.txt", b.get("/").data)


class TestG4(Base):
    def test_only_owner_or_admin_manage(self):
        a, b, m, r = (self.clients[x] for x in ("alice", "bob", "mallory", "root"))
        d = self.upload(a)
        self.post(a, f"/docs/{d}/share", username="bob", level="download")
        self.assertEqual(self.post(b, f"/docs/{d}/share", username="mallory", level="view").status_code, 403)
        self.assertEqual(self.post(b, f"/docs/{d}/revoke", username="bob").status_code, 403)
        self.assertEqual(self.post(b, f"/docs/{d}/delete").status_code, 403)
        for fn in ("share", "revoke", "delete"):
            self.assertEqual(self.post(m, f"/docs/{d}/{fn}", username="mallory", level="view").status_code, 404)
        self.assertEqual(b.get(f"/docs/{d}/view").status_code, 200)          # still intact
        self.assertEqual(self.post(r, f"/docs/{d}/revoke", username="bob").status_code, 302)  # admin may
        self.assertEqual(self.post(a, f"/docs/{d}/delete").status_code, 302)
        self.assertEqual(a.get(f"/docs/{d}/view").status_code, 404)


class TestG5(Base):
    def test_one_entry_per_action_and_chain(self):
        a, b = self.clients["alice"], self.clients["bob"]
        d = self.upload(a)
        self.post(a, f"/docs/{d}/share", username="bob", level="download")
        b.get(f"/docs/{d}/view"); b.get(f"/docs/{d}/download")
        self.post(a, f"/docs/{d}/revoke", username="bob")
        for action in ("upload", "share", "view", "download", "revoke"):
            self.assertEqual(self.count(action), 1, action)
        self.assertEqual(self.count("login"), 4)
        with self.app.app_context():
            self.assertTrue(self.app.verify_chain()[0])

    def test_cannot_edit_or_delete(self):
        self.upload(self.clients["alice"])
        with sqlite3.connect(self.tmp.name) as c:
            with self.assertRaises(sqlite3.DatabaseError):
                c.execute("UPDATE audit SET actor='x'")
            with self.assertRaises(sqlite3.DatabaseError):
                c.execute("DELETE FROM audit")

    def test_tampering_is_detected(self):
        self.upload(self.clients["alice"])
        with sqlite3.connect(self.tmp.name) as c:       # attacker with raw DB access drops the trigger
            c.execute("DROP TRIGGER audit_no_update")
            c.execute("UPDATE audit SET actor='nobody' WHERE action='upload'")
        with self.app.app_context():
            self.assertFalse(self.app.verify_chain()[0])

    def test_visibility(self):
        a, b, r = self.clients["alice"], self.clients["bob"], self.clients["root"]
        self.upload(a)
        self.assertIn(b"upload", a.get("/audit").data)
        self.assertNotIn(b"upload", b.get("/audit").data)
        self.assertIn(b"Hash-chain integrity", r.get("/audit").data)


if __name__ == "__main__":
    unittest.main()
