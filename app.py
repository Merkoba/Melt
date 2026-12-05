"""Melt: a small Flask service to publish and share markdown documents."""

import hmac
import os
import secrets
import sqlite3
import string
import time
from pathlib import Path
from typing import Any

from flask import Flask, Response, abort, g, jsonify, render_template, request, url_for
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DATABASE = os.environ.get("MELT_DATABASE", str(BASE_DIR / "melt.db"))
PORT = int(os.environ.get("MELT_PORT", "8374"))
DEBUG = os.environ.get("MELT_DEBUG", "") == "1"
PROXY_HOPS = int(os.environ.get("MELT_PROXY_HOPS", "1"))
MAX_CONTENT_LENGTH = 500_000
MAX_TITLE_LENGTH = 200
ID_LENGTH = 8
PASSWORD_LENGTH = 12
RATE_LIMIT_REQUESTS = 10
RATE_LIMIT_WINDOW = 60
ALPHABET = string.ascii_letters + string.digits

# Prefixes of werkzeug password hashes, used to tell them apart from legacy plaintext passwords
HASH_PREFIXES = ("scrypt:", "pbkdf2:")

app = Flask(__name__)

# Reject oversized request bodies before parsing them.
# JSON escaping can turn a single character into up to 6 bytes, plus some room for the title.
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH * 6 + 64 * 1024

if PROXY_HOPS > 0:
    # Trust X-Forwarded-* headers set by this many reverse proxies in front of the app
    app.wsgi_app = ProxyFix(  # type: ignore[method-assign]
        app.wsgi_app,
        x_for=PROXY_HOPS,
        x_proto=PROXY_HOPS,
        x_host=PROXY_HOPS,
        x_prefix=PROXY_HOPS,
    )


class ApiError(Exception):
    """An error that is returned to API clients as a JSON message."""

    def __init__(self, message: str, status: int) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


@app.errorhandler(ApiError)
def handle_api_error(error: ApiError) -> tuple[Response, int]:
    """Turn an ApiError into a JSON response."""
    return jsonify({"error": error.message}), error.status


@app.errorhandler(RequestEntityTooLarge)
def handle_too_large(error: RequestEntityTooLarge) -> tuple[Response, int]:
    """Answer oversized uploads with JSON instead of an HTML error page."""
    return jsonify({"error": "Request is too large"}), 413


def get_db() -> sqlite3.Connection:
    """Return the database connection of the current app context, opening it on first use."""
    if "database" not in g:
        g.database = sqlite3.connect(DATABASE)
        g.database.row_factory = sqlite3.Row

    db: sqlite3.Connection = g.database
    return db


@app.teardown_appcontext
def close_db(exception: BaseException | None) -> None:
    """Close the database connection when the app context ends."""
    db = g.pop("database", None)

    if db is not None:
        db.close()


def init_db() -> None:
    """Create the tables and indexes if they don't exist yet."""
    with app.app_context():
        db = get_db()

        db.execute("""
            CREATE TABLE IF NOT EXISTS Document (
                id TEXT PRIMARY KEY,
                title TEXT,
                content TEXT,
                date_created INTEGER,
                date_modified INTEGER,
                password TEXT,
                ip_address TEXT
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS RateLimit (
                ip_address TEXT,
                timestamp INTEGER
            )
        """)

        db.execute("CREATE INDEX IF NOT EXISTS RateLimitIp ON RateLimit (ip_address, timestamp)")
        db.commit()


def random_string(length: int) -> str:
    """Return a cryptographically secure random alphanumeric string."""
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


def client_ip() -> str:
    """Return the client address (already resolved from proxy headers by ProxyFix)."""
    return request.remote_addr or "unknown"


def check_rate_limit(ip: str) -> bool:
    """Record a request from this IP and return False if it exceeded the limit."""
    db = get_db()
    now = int(time.time())
    window_start = now - RATE_LIMIT_WINDOW
    db.execute("DELETE FROM RateLimit WHERE timestamp < ?", (window_start,))

    count = db.execute(
        "SELECT COUNT(*) FROM RateLimit WHERE ip_address = ? AND timestamp >= ?",
        (ip, window_start),
    ).fetchone()[0]

    allowed: bool = count < RATE_LIMIT_REQUESTS

    if allowed:
        db.execute("INSERT INTO RateLimit (ip_address, timestamp) VALUES (?, ?)", (ip, now))

    db.commit()
    return allowed


def start_api_request() -> dict[str, Any]:
    """Apply the rate limit and return the JSON body of the request."""
    if not check_rate_limit(client_ip()):
        raise ApiError("Rate limit exceeded. Try again in a minute.", 429)

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        raise ApiError("Invalid JSON", 400)

    return data


def get_text(data: dict[str, Any], key: str) -> str:
    """Return a string field from the JSON body, ignoring values of other types."""
    value = data.get(key)
    return value if isinstance(value, str) else ""


def read_document_fields(data: dict[str, Any]) -> tuple[str, str]:
    """Validate and return the title and content sent by the client."""
    title = get_text(data, "title").strip()
    content = get_text(data, "content").rstrip()

    if not content:
        raise ApiError("Content is required", 400)

    if len(content) > MAX_CONTENT_LENGTH:
        raise ApiError(f"Content exceeds max length of {MAX_CONTENT_LENGTH} characters", 400)

    if len(title) > MAX_TITLE_LENGTH:
        raise ApiError(f"Title exceeds max length of {MAX_TITLE_LENGTH} characters", 400)

    return title, content


def fetch_document(doc_id: str) -> sqlite3.Row | None:
    """Return the document with this id, or None."""
    row: sqlite3.Row | None = get_db().execute("SELECT * FROM Document WHERE id = ?", (doc_id,)).fetchone()
    return row


def verify_password(doc: sqlite3.Row, password: str) -> bool:
    """Check a password against a document, upgrading legacy plaintext passwords to hashes."""
    stored = doc["password"] or ""

    if stored.startswith(HASH_PREFIXES):
        return check_password_hash(stored, password)

    # Older documents stored the password in plaintext: compare in constant time,
    # then replace it with a hash so the plaintext disappears from the database.
    if not hmac.compare_digest(stored.encode(), password.encode()):
        return False

    db = get_db()
    db.execute("UPDATE Document SET password = ? WHERE id = ?", (generate_password_hash(password), doc["id"]))
    db.commit()
    return True


def authorize(data: dict[str, Any]) -> sqlite3.Row:
    """Return the document named in the request if the password matches."""
    doc_id = get_text(data, "id").strip()
    password = get_text(data, "password")

    if not doc_id or not password:
        raise ApiError("Missing id or password", 400)

    doc = fetch_document(doc_id)

    if doc is None:
        raise ApiError("Document not found", 404)

    if not verify_password(doc, password):
        raise ApiError("Incorrect password", 403)

    return doc


def document_url(doc_id: str) -> str:
    """Return the public URL of a document."""
    return url_for("view_document", doc_id=doc_id, _external=True)


@app.route("/")
def index() -> str:
    """Show the page to create a document."""
    return render_template("index.html")


@app.route("/edit")
def edit_page() -> str:
    """Show the page to edit or delete a document."""
    return render_template("edit_page.html")


@app.route("/upload", methods=["POST"])
def upload() -> Response:
    """Create a document and return its id, URL, and edit password."""
    data = start_api_request()
    title, content = read_document_fields(data)
    password = random_string(PASSWORD_LENGTH)
    now = int(time.time())
    db = get_db()
    doc_id = random_string(ID_LENGTH)

    while fetch_document(doc_id) is not None:
        doc_id = random_string(ID_LENGTH)

    db.execute(
        """
        INSERT INTO Document (id, title, content, date_created, date_modified, password, ip_address)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (doc_id, title, content, now, now, generate_password_hash(password), client_ip()),
    )

    db.commit()
    return jsonify({"url": document_url(doc_id), "id": doc_id, "password": password})


@app.route("/<doc_id>")
def view_document(doc_id: str) -> str:
    """Render a document."""
    doc = fetch_document(doc_id)

    if doc is None:
        abort(404)

    return render_template("view.html", doc=doc)


@app.route("/api/get_document", methods=["POST"])
def api_get_document() -> Response:
    """Return the title and content of a document, used by the edit page."""
    doc = authorize(start_api_request())
    return jsonify({"title": doc["title"] or "", "content": doc["content"] or ""})


@app.route("/api/edit", methods=["POST"])
def api_edit() -> Response:
    """Replace the title and content of a document."""
    data = start_api_request()
    doc = authorize(data)
    title, content = read_document_fields(data)
    db = get_db()

    db.execute(
        "UPDATE Document SET title = ?, content = ?, date_modified = ? WHERE id = ?",
        (title, content, int(time.time()), doc["id"]),
    )

    db.commit()
    return jsonify({"success": True, "url": document_url(doc["id"])})


@app.route("/api/delete", methods=["POST"])
def api_delete() -> Response:
    """Delete a document."""
    doc = authorize(start_api_request())
    db = get_db()
    db.execute("DELETE FROM Document WHERE id = ?", (doc["id"],))
    db.commit()
    return jsonify({"success": True})


# Creating the tables is idempotent, so it's safe to run on every start,
# including under WSGI servers like gunicorn that never run the __main__ block.
init_db()

if __name__ == "__main__":
    app.run(debug=DEBUG, port=PORT)
