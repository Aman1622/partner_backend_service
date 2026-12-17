import os
import sqlite3
import threading
import uuid
from functools import wraps
from pathlib import Path

from flask import Flask, g, jsonify, make_response, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

from planify_client import PlanifyClientError, PlanifySDKClient

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = os.environ.get("PARTNER_DB_PATH", str(BASE_DIR / "partner.db"))
SECRET_KEY = os.environ.get("PARTNER_SECRET_KEY", "dev-change-me-in-production")
PARTNER_TOKEN_MAX_AGE_SECONDS = int(os.environ.get("PARTNER_TOKEN_MAX_AGE_SECONDS", "86400"))
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.environ.get("ALLOWED_ORIGINS", "*").split(",")
    if origin.strip()
]

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY

_serializer = URLSafeTimedSerializer(SECRET_KEY, salt="partner-auth-v1")
_user_locks: dict[str, threading.Lock] = {}
_locks_guard = threading.Lock()


def _get_user_lock(external_user_id: str) -> threading.Lock:
    with _locks_guard:
        if external_user_id not in _user_locks:
            _user_locks[external_user_id] = threading.Lock()
        return _user_locks[external_user_id]


# ---------------------------------------------------------------------------
# Database Helpers (SQLite)
# ---------------------------------------------------------------------------

def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH, timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                external_user_id TEXT NOT NULL UNIQUE,
                name TEXT DEFAULT '',
                phone TEXT UNIQUE,
                email TEXT UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS partner_sdk_sessions (
                external_user_id TEXT PRIMARY KEY,
                refresh_token TEXT NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (external_user_id) REFERENCES users (external_user_id)
                    ON DELETE CASCADE
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


init_db()


# ---------------------------------------------------------------------------
# CORS Support (No extra third-party package required)
# ---------------------------------------------------------------------------

@app.before_request
def handle_cors_preflight():
    if request.method == "OPTIONS":
        resp = make_response("", 204)
        return _apply_cors_headers(resp)


@app.after_request
def _apply_cors_headers(response):
    origin = request.headers.get("Origin")
    if "*" in ALLOWED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin or "*"
    elif origin and origin in ALLOWED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin

    response.headers["Vary"] = "Origin"
    response.headers["Access-Control-Allow-Credentials"] = "true"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = (
        "Authorization, Content-Type, Accept, Origin, Idempotency-Key, X-Idempotency-Key"
    )
    return response


# ---------------------------------------------------------------------------
# Partner A Auth Helpers & Decorator
# ---------------------------------------------------------------------------

def _issue_partner_token(user_row: sqlite3.Row) -> str:
    return _serializer.dumps(
        {
            "user_id": user_row["id"],
            "external_user_id": user_row["external_user_id"],
        }
    )


def _public_user_dict(user_row: sqlite3.Row) -> dict:
    return {
        "id": user_row["id"],
        "external_user_id": user_row["external_user_id"],
        "name": user_row["name"],
        "phone": user_row["phone"],
        "email": user_row["email"],
    }


def partner_auth_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"status": False, "message": "Authorization Bearer token required."}), 401

        raw_token = auth_header.split(" ", 1)[1].strip()
        try:
            claims = _serializer.loads(raw_token, max_age=PARTNER_TOKEN_MAX_AGE_SECONDS)
        except SignatureExpired:
            return jsonify({"status": False, "message": "Partner token expired. Please login again."}), 401
        except BadSignature:
            return jsonify({"status": False, "message": "Invalid partner token."}), 401

        db = get_db()
        user_row = db.execute(
            "SELECT * FROM users WHERE id = ? AND external_user_id = ?",
            (claims.get("user_id"), claims.get("external_user_id")),
        ).fetchone()
        if not user_row:
            return jsonify({"status": False, "message": "Partner user not found."}), 401

        g.current_user = user_row
        return fn(*args, **kwargs)

    return wrapper


def _establish_planify_session(user_row: sqlite3.Row) -> dict:
    """Exchange Partner A credentials + user identity for Planify JWTs, storing refresh_token."""
    client = PlanifySDKClient()
    ext_id = user_row["external_user_id"]

    with _get_user_lock(ext_id):
        payload = client.create_session(
            external_user_id=ext_id,
            phone=user_row["phone"],
            email=user_row["email"],
            name=user_row["name"],
        )
        db = get_db()
        db.execute(
            """
            INSERT INTO partner_sdk_sessions (external_user_id, refresh_token, updated_at)
            VALUES (?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(external_user_id) DO UPDATE SET
                refresh_token = excluded.refresh_token,
                updated_at = CURRENT_TIMESTAMP
            """,
            (ext_id, payload["refresh_token"]),
        )
        db.commit()

    return {
        "access_token": payload["access_token"],
        "planify_user": payload.get("user"),
        "partner": payload.get("partner"),
    }


# ---------------------------------------------------------------------------
# Health Check
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return jsonify(
        {
            "status": "ok",
            "service": "partner-backend-service",
            "planify_base_url": os.environ.get("PLANIFY_BASE_URL", "https://testing.planify.in"),
            "credentials_configured": bool(
                os.environ.get("PLANIFY_API_KEY") and os.environ.get("PLANIFY_API_SECRET")
            ),
        }
    ), 200


# ---------------------------------------------------------------------------
# Partner A Signup, Login & Profile
# ---------------------------------------------------------------------------

@app.post("/api/auth/signup")
def signup():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    phone = (data.get("phone") or "").strip() or None
    email = (data.get("email") or "").strip().lower() or None
    password = data.get("password") or ""
    include_sdk_session = bool(data.get("include_sdk_session", True))

    if not phone and not email:
        return jsonify({"status": False, "message": "At least one of 'phone' or 'email' is required."}), 400
    if len(password) < 6:
        return jsonify({"status": False, "message": "Password must be at least 6 characters."}), 400

    db = get_db()
    if phone and db.execute("SELECT 1 FROM users WHERE phone = ?", (phone,)).fetchone():
        return jsonify({"status": False, "message": "User with this phone already exists."}), 409
    if email and db.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
        return jsonify({"status": False, "message": "User with this email already exists."}), 409

    ext_id = f"pa_{uuid.uuid4().hex[:12]}"
    db.execute(
        """
        INSERT INTO users (external_user_id, name, phone, email, password_hash)
        VALUES (?, ?, ?, ?, ?)
        """,
        (ext_id, name, phone, email, generate_password_hash(password)),
    )
    db.commit()

    user_row = db.execute("SELECT * FROM users WHERE external_user_id = ?", (ext_id,)).fetchone()
    partner_token = _issue_partner_token(user_row)

    response = {
        "status": True,
        "message": "Signup successful.",
        "partner_token": partner_token,
        "user": _public_user_dict(user_row),
    }

    if include_sdk_session:
        try:
            response["sdk_session"] = _establish_planify_session(user_row)
        except PlanifyClientError as exc:
            response["sdk_session_error"] = exc.payload

    return jsonify(response), 201


@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    identifier = (data.get("identifier") or data.get("phone") or data.get("email") or "").strip()
    password = data.get("password") or ""
    include_sdk_session = bool(data.get("include_sdk_session", True))

    if not identifier or not password:
        return jsonify({"status": False, "message": "Identifier (phone/email) and password are required."}), 400

    db = get_db()
    user_row = db.execute(
        "SELECT * FROM users WHERE phone = ? OR email = ?",
        (identifier, identifier.lower()),
    ).fetchone()

    if not user_row or not check_password_hash(user_row["password_hash"], password):
        return jsonify({"status": False, "message": "Invalid credentials."}), 401

    partner_token = _issue_partner_token(user_row)
    response = {
        "status": True,
        "message": "Login successful.",
        "partner_token": partner_token,
        "user": _public_user_dict(user_row),
    }

    if include_sdk_session:
        try:
            response["sdk_session"] = _establish_planify_session(user_row)
        except PlanifyClientError as exc:
            response["sdk_session_error"] = exc.payload

    return jsonify(response), 200


@app.get("/api/auth/me")
@partner_auth_required
def me():
    return jsonify({"status": True, "user": _public_user_dict(g.current_user)}), 200


# ---------------------------------------------------------------------------
# Planify SDK Session, Silent Refresh & Revoke (Server-to-Server)
# ---------------------------------------------------------------------------

@app.post("/api/sdk/session")
@partner_auth_required
def create_sdk_session():
    """
    Returns a fresh Planify SDK ``access_token`` for the logged-in Partner A user.
    ``refresh_token`` stays stored server-side in SQLite.
    """
    try:
        sdk_session = _establish_planify_session(g.current_user)
    except PlanifyClientError as exc:
        return jsonify({"status": False, "error": exc.payload}), exc.status_code

    return jsonify({"status": True, **sdk_session}), 200


@app.post("/api/sdk/refresh")
@partner_auth_required
def refresh_sdk_session():
    """
    Rotates the stored Planify ``refresh_token`` and returns ONLY the new
    ``access_token`` to the frontend SDK. Falls back transparently to
    ``/auth/session/`` if the refresh token expired or was revoked.
    """
    user_row = g.current_user
    ext_id = user_row["external_user_id"]
    client = PlanifySDKClient()

    with _get_user_lock(ext_id):
        db = get_db()
        row = db.execute(
            "SELECT refresh_token FROM partner_sdk_sessions WHERE external_user_id = ?",
            (ext_id,),
        ).fetchone()

        if row and row["refresh_token"]:
            try:
                refreshed = client.refresh_session(row["refresh_token"])
                db.execute(
                    """
                    UPDATE partner_sdk_sessions
                    SET refresh_token = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE external_user_id = ?
                    """,
                    (refreshed["refresh_token"], ext_id),
                )
                db.commit()
                return jsonify({"status": True, "access_token": refreshed["access_token"]}), 200
            except PlanifyClientError:
                # Fall through to mint a fresh session using S2S API credentials
                pass

    try:
        sdk_session = _establish_planify_session(user_row)
    except PlanifyClientError as exc:
        return jsonify({"status": False, "error": exc.payload}), exc.status_code

    return jsonify({"status": True, "access_token": sdk_session["access_token"]}), 200


@app.post("/api/sdk/logout")
@partner_auth_required
def revoke_sdk_session():
    """Revokes the Planify session (if access_token provided) and clears local refresh_token."""
    data = request.get_json(silent=True) or {}
    sdk_access_token = (data.get("sdk_access_token") or "").strip()
    ext_id = g.current_user["external_user_id"]

    db = get_db()
    row = db.execute(
        "SELECT refresh_token FROM partner_sdk_sessions WHERE external_user_id = ?",
        (ext_id,),
    ).fetchone()

    if row and row["refresh_token"] and sdk_access_token:
        try:
            PlanifySDKClient().revoke_session(
                access_token=sdk_access_token,
                refresh_token=row["refresh_token"],
            )
        except PlanifyClientError:
            pass

    db.execute("DELETE FROM partner_sdk_sessions WHERE external_user_id = ?", (ext_id,))
    db.commit()
    return jsonify({"status": True, "message": "SDK session logged out."}), 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5001"))
    app.run(host="0.0.0.0", port=port, debug=os.environ.get("FLASK_DEBUG") == "1")
