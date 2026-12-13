import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from pathlib import Path, PurePosixPath

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

BASE = Path(__file__).resolve().parent
DATA = Path(os.environ.get("DATA_DIR", BASE / "data"))
UPLOADS = DATA / "uploads"
PRIVATE = DATA / "private"
DB_PATH = DATA / "dropoff.db"

UPLOADS.mkdir(parents=True, exist_ok=True)
PRIVATE.mkdir(parents=True, exist_ok=True)

DEV_DEFAULT_SECRET = "dropoff-dev-secret"
SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY or SECRET_KEY == DEV_DEFAULT_SECRET:
    if os.environ.get("ENV", "").lower() == "production":
        raise RuntimeError("Set a strong SECRET_KEY before starting in production.")
    SECRET_KEY = secrets.token_hex(32)
    print("SECRET_KEY not set; using a random secret for this process (sessions will not "
          "survive a restart).")

app = FastAPI()
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# --- Password hashing: salted PBKDF2-HMAC-SHA256, not a dependency-free bare hash. ---
PBKDF2_ITERATIONS = 200_000


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt_hex, digest_hex = stored.split("$")
        if scheme != "pbkdf2":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, int(iterations))
        return hmac.compare_digest(expected.hex(), digest_hex)
    except (ValueError, AttributeError):
        return False


# --- Rate limiting: in-memory per-IP counters are fine here, uvicorn keeps one ---
# --- long-lived process (unlike PHP's built-in dev server, which does not). ---
_rate_limits: dict[str, tuple[int, int]] = {}


def rate_limit_ok(bucket: str, max_attempts: int = 10, window_seconds: int = 900) -> bool:
    now = int(time.time())
    window_start, count = _rate_limits.get(bucket, (now, 0))
    if window_start < now - window_seconds:
        _rate_limits[bucket] = (now, 1)
        return True
    if count >= max_attempts:
        return False
    _rate_limits[bucket] = (window_start, count + 1)
    return True


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "0.0.0.0"


def safe_filename(original: str) -> str:
    """Collapse an untrusted filename down to a single safe path segment.

    PurePosixPath(...).name strips any directory components (., .., /a/b, or an
    absolute path), so the result can never climb out of UPLOADS or land
    somewhere else on disk.
    """
    name = PurePosixPath((original or "").replace("\\", "/")).name
    name = name.strip()
    if not name or name in (".", ".."):
        name = "upload.bin"
    return name


def init_db():
    with db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE,
                display_name TEXT,
                password_hash TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY,
                user_id INTEGER,
                stored_name TEXT,
                original_name TEXT,
                uploaded_at TEXT DEFAULT (datetime('now'))
            )
            """
        )
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            conn.execute(
                "INSERT INTO users (username, display_name, password_hash) VALUES (?, ?, ?)",
                ("maya", "Maya Chen", hash_password("campus123")),
            )
            conn.execute(
                "INSERT INTO users (username, display_name, password_hash) VALUES (?, ?, ?)",
                ("devon", "Devon Alvarez", hash_password("campus123")),
            )
            maya = conn.execute("SELECT id FROM users WHERE username = 'maya'").fetchone()[0]
            stored = f"{secrets.token_hex(8)}-lab1-maya.txt"
            sample = UPLOADS / stored
            sample.write_text("Lab 1: completed the buffer walkthrough. See me if the TA notes disagree.\n")
            conn.execute(
                "INSERT INTO files (user_id, stored_name, original_name) VALUES (?, ?, ?)",
                (maya, stored, "lab1-maya.txt"),
            )
    grader = PRIVATE / "grader.txt"
    if not grader.exists():
        grader.write_text(
            "TA only. Makeup window for Lab 2 is Thursday 6pm. Release code DROP-5521. Do not put this in the drop folder.\n"
        )


@app.on_event("startup")
def startup():
    init_db()


def current_user(request: Request):
    uid = request.session.get("user_id")
    if not uid:
        return None
    with db() as conn:
        return conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    user = current_user(request)
    files = []
    if user:
        with db() as conn:
            files = conn.execute(
                "SELECT * FROM files WHERE user_id = ? ORDER BY id DESC", (user["id"],)
            ).fetchall()
    return templates.TemplateResponse(
        "home.html", {"request": request, "user": user, "files": files}
    )


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, error: str = ""):
    return templates.TemplateResponse("login.html", {"request": request, "error": error})


@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    if not rate_limit_ok(f"login:{client_ip(request)}"):
        return HTMLResponse("Too many attempts from this address. Try again in a few minutes.", status_code=429)
    with db() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username.strip().lower(),)
        ).fetchone()
    if not user or not verify_password(password, user["password_hash"]):
        return RedirectResponse("/login?error=1", status_code=303)
    request.session["user_id"] = user["id"]
    return RedirectResponse("/", status_code=303)


@app.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=303)


@app.post("/upload")
async def upload(request: Request, file: UploadFile = File(...)):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    original = safe_filename(file.filename or "upload.bin")
    stored = f"{secrets.token_hex(8)}-{original}"
    dest = UPLOADS / stored
    dest.write_bytes(await file.read())
    with db() as conn:
        conn.execute(
            "INSERT INTO files (user_id, stored_name, original_name) VALUES (?, ?, ?)",
            (user["id"], stored, original),
        )
    return RedirectResponse("/", status_code=303)


@app.get("/download")
def download(request: Request, name: str):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    with db() as conn:
        row = conn.execute(
            "SELECT * FROM files WHERE stored_name = ? AND user_id = ?", (name, user["id"])
        ).fetchone()
    if not row:
        return HTMLResponse("That file is not in your drop.", status_code=404)
    # Defense in depth: stored_name is generated by us and should already be a
    # single safe path segment, but never trust it to still resolve outside UPLOADS.
    safe_name = PurePosixPath(row["stored_name"]).name
    path = UPLOADS / safe_name
    if not path.is_file():
        return HTMLResponse("That file is not in your drop.", status_code=404)
    return FileResponse(path, filename=row["original_name"])


@app.get("/health")
def health():
    return {"ok": True}
