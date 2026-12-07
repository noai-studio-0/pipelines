import hashlib
import hmac
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path

from tornado.web import Application, RequestHandler, authenticated


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)


def initialize(database, flag, password=None, *, admin_password=None):
    """Create both accounts, returning the player password only when it changes."""
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS player (
            username TEXT PRIMARY KEY, salt BLOB NOT NULL, digest BLOB NOT NULL
        )""")
        if "role" not in {row[1] for row in db.execute("PRAGMA table_info(player)")}:
            db.execute("ALTER TABLE player ADD COLUMN role TEXT NOT NULL DEFAULT 'player'")
        db.execute("""CREATE TABLE IF NOT EXISTS pipelines (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL,
            flag TEXT NOT NULL
        )""")
        db.execute("""INSERT INTO pipelines (id, name, status, flag)
                      VALUES (1, 'Release build', 'success', ?)
                      ON CONFLICT(id) DO UPDATE SET flag = excluded.flag""", (flag,))

        issued = None
        for username, supplied in (("player", password), ("admin", admin_password)):
            if supplied is None and db.execute(
                    "SELECT 1 FROM player WHERE username = ?", (username,)).fetchone():
                continue
            credential = supplied or secrets.token_urlsafe(16)
            salt = secrets.token_bytes(16)
            db.execute("""INSERT OR REPLACE INTO player (username, salt, digest, role)
                          VALUES (?, ?, ?, ?)""",
                       (username, salt, password_hash(credential, salt), username))
            if username == "player":
                issued = credential
        return issued


class GameHandler(RequestHandler):
    def set_default_headers(self):
        self.set_header("Cache-Control", "no-store")

    def get_current_user(self):
        session = self.get_signed_cookie("session", max_age_days=1)
        for username, active_session in self.settings["sessions"].items():
            if session == active_session:
                with closing(sqlite3.connect(self.settings["database"])) as db:
                    return db.execute("SELECT username, role FROM player WHERE username = ?",
                                      (username,)).fetchone()
        return None


class Login(GameHandler):
    def get(self):
        if self.current_user:
            self.redirect("/")
        else:
            self.render("login.html", error=None)

    def post(self):
        username = self.get_body_argument("username", "")
        password = self.get_body_argument("password", "", strip=False)
        with closing(sqlite3.connect(self.settings["database"])) as db:
            row = db.execute("SELECT salt, digest FROM player WHERE username = ?",
                             (username,)).fetchone()
        if not row or not hmac.compare_digest(password_hash(password, row[0]), row[1]):
            self.set_status(401)
            self.render("login.html", error="Incorrect username or password.")
            return
        session = secrets.token_urlsafe(32)
        self.settings["sessions"][username] = session.encode()
        self.set_signed_cookie("session", session, expires_days=1,
                               httponly=True, samesite="Lax")
        self.redirect("/", status=303)


class PipelineData(GameHandler):
    @authenticated
    def get(self):
        with closing(sqlite3.connect(self.settings["database"])) as db:
            db.row_factory = sqlite3.Row
            query = "SELECT id, name, status FROM pipelines ORDER BY id"
            if self.current_user[1] == "admin":
                query = "SELECT id, name, status, flag FROM pipelines ORDER BY id"
            records = [dict(row) for row in db.execute(query)]
        if self.request.path.startswith("/api/"):
            self.write({"pipelines": records})
        else:
            self.render("index.html", pipelines=records)


def make_app(database):
    endpoints = [
        (r"/login", Login),
        (r"/", PipelineData),
        (r"/api/pipelines/?", PipelineData),
    ]
    return Application(
        endpoints,
        database=database,
        sessions={},
        template_path=str(Path(__file__).with_name("templates")),
        login_url="/login",
        cookie_secret="pipeline-game-local-cookie-key",  # Fixed for the game.
        xsrf_cookies=True,
    )
