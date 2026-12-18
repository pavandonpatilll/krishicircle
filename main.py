
import hashlib
import hmac
import os
import secrets
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

# --------------------------------------------------
# APP CONFIGURATION
# --------------------------------------------------

BASE = Path(__file__).resolve().parent
DB = BASE / "farmer_social.db"
UPLOAD_DIR = BASE / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="KrishiCircle API", version="1.2.0")

# CORS allows the separate frontend (Render Static Site) and local VS Code Live Server.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
        "http://127.0.0.1:5501",
        "http://localhost:5501",
        "http://127.0.0.1:5502",
        "http://localhost:5502",
        "http://127.0.0.1:5503",
        "http://localhost:5503",
        "https://krishicircle-frontend.onrender.com",
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/uploads", StaticFiles(directory=str(UPLOAD_DIR)), name="uploads")


# --------------------------------------------------
# DATABASE
# --------------------------------------------------

def db():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            mobile TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'farmer',
            village TEXT DEFAULT '',
            district TEXT DEFAULT '',
            state TEXT DEFAULT '',
            bio TEXT DEFAULT '',
            verified INTEGER DEFAULT 0,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions(
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS posts(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            body TEXT DEFAULT '',
            media_url TEXT DEFAULT '',
            media_type TEXT DEFAULT 'text',
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS likes(
            user_id INTEGER NOT NULL,
            post_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY(user_id, post_id),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS comments(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            post_id INTEGER NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS follows(
            follower_id INTEGER NOT NULL,
            following_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY(follower_id, following_id),
            FOREIGN KEY(follower_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(following_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS groups_table(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT DEFAULT '',
            creator_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(creator_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS group_members(
            group_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY(group_id,user_id),
            FOREIGN KEY(group_id) REFERENCES groups_table(id) ON DELETE CASCADE,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS messages(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL,
            receiver_id INTEGER NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(receiver_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """)


init_db()


# --------------------------------------------------
# COMMON HELPERS
# --------------------------------------------------

def now():
    return datetime.utcnow().isoformat(timespec="seconds") + "Z"


def normalize_mobile(value: str) -> str:
    digits = "".join(ch for ch in value if ch.isdigit())

    # Accept Indian +91 prefix.
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]

    return digits


def hash_password(password: str):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        180000
    )
    return salt.hex() + "$" + digest.hex()


def verify_password(password, stored):
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        test = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            bytes.fromhex(salt_hex),
            180000
        )
        return hmac.compare_digest(test.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def public_user(u):
    return {
        k: u.get(k)
        for k in (
            "id", "name", "role", "village", "district",
            "state", "bio", "verified", "created_at"
        )
    }


def current_user(authorization: Optional[str]):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Please login")

    token = authorization.split(" ", 1)[1].strip()

    with db() as c:
        row = c.execute("""
            SELECT u.*
            FROM users u
            JOIN sessions s ON s.user_id = u.id
            WHERE s.token = ?
        """, (token,)).fetchone()

    if not row:
        raise HTTPException(401, "Session expired. Please login again.")

    return dict(row)


def user_from_header(authorization):
    return current_user(authorization)


def require_admin(authorization):
    user = user_from_header(authorization)

    if user["role"] != "admin":
        raise HTTPException(403, "Admin access only")

    return user


# --------------------------------------------------
# REQUEST MODELS
# --------------------------------------------------

class RegisterIn(BaseModel):
    name: str = Field(min_length=2, max_length=70)
    mobile: str = Field(min_length=10, max_length=20)
    password: str = Field(min_length=6, max_length=100)
    role: str = "farmer"
    village: str = Field(default="", max_length=100)
    district: str = Field(default="", max_length=100)
    state: str = Field(default="", max_length=100)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value):
        value = value.strip()
        if len(value) < 2:
            raise ValueError("Please enter your name")
        return value

    @field_validator("mobile")
    @classmethod
    def clean_mobile(cls, value):
        value = normalize_mobile(value)
        if len(value) != 10:
            raise ValueError("Enter a valid 10-digit mobile number")
        return value

    @field_validator("role")
    @classmethod
    def clean_role(cls, value):
        if value not in ("farmer", "company", "expert"):
            raise ValueError("Choose a valid account type")
        return value


class LoginIn(BaseModel):
    mobile: str = Field(min_length=1, max_length=20)
    password: str = Field(min_length=1, max_length=100)


class ProfileUpdateIn(BaseModel):
    name: str = Field(min_length=2, max_length=70)
    village: str = Field(default="", max_length=100)
    district: str = Field(default="", max_length=100)
    state: str = Field(default="", max_length=100)
    bio: str = Field(default="", max_length=500)


class PostIn(BaseModel):
    body: str = Field(default="", max_length=3000)
    media_url: str = Field(default="", max_length=500)
    media_type: str = "text"


class CommentIn(BaseModel):
    body: str = Field(min_length=1, max_length=1000)


class GroupIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    description: str = Field(default="", max_length=500)


class MessageIn(BaseModel):
    receiver_id: int
    body: str = Field(min_length=1, max_length=2000)


class AdminSetupIn(BaseModel):
    setup_key: str = Field(min_length=12, max_length=200)


# --------------------------------------------------
# HOME AND HEALTH
# --------------------------------------------------

@app.get("/")
def home():
    # Backend root is an API status page, not the user-facing frontend.
    return {
        "status": "ok",
        "service": "KrishiCircle Backend API",
        "message": "Backend is running. Open the frontend to use KrishiCircle.",
        "frontend": "https://krishicircle-frontend.onrender.com",
        "health": "/api/health",
        "api_docs": "/docs"
    }


@app.get("/admin.html")
def admin_page():
    return FileResponse(BASE / "admin.html")


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "service": "KrishiCircle"
    }


# --------------------------------------------------
# REGISTER AND LOGIN
# --------------------------------------------------

@app.post("/api/register")
def register(data: RegisterIn):
    with db() as c:

        existing = c.execute(
            "SELECT id FROM users WHERE mobile=?",
            (data.mobile,)
        ).fetchone()

        if existing:
            raise HTTPException(
                409,
                "This mobile number is already registered. Please login."
            )

        try:
            cur = c.execute("""
                INSERT INTO users(
                    name,mobile,password_hash,role,
                    village,district,state,created_at
                )
                VALUES(?,?,?,?,?,?,?,?)
            """, (
                data.name,
                data.mobile,
                hash_password(data.password),
                data.role,
                data.village.strip(),
                data.district.strip(),
                data.state.strip(),
                now()
            ))

        except sqlite3.IntegrityError:
            raise HTTPException(
                409,
                "This mobile number is already registered. Please login."
            )

        uid = cur.lastrowid
        token = secrets.token_urlsafe(32)

        c.execute("""
            INSERT INTO sessions(token,user_id,created_at)
            VALUES(?,?,?)
        """, (token, uid, now()))

        row = c.execute(
            "SELECT * FROM users WHERE id=?",
            (uid,)
        ).fetchone()

    return {
        "token": token,
        "user": public_user(dict(row))
    }


@app.post("/api/login")
def login(data: LoginIn):
    mobile = normalize_mobile(data.mobile)

    if len(mobile) != 10:
        raise HTTPException(400, "Enter a valid 10-digit mobile number")

    with db() as c:
        row = c.execute(
            "SELECT * FROM users WHERE mobile=?",
            (mobile,)
        ).fetchone()

        if not row or not verify_password(data.password, row["password_hash"]):
            raise HTTPException(
                401,
                "Mobile number or password is incorrect"
            )

        token = secrets.token_urlsafe(32)

        c.execute("""
            INSERT INTO sessions(token,user_id,created_at)
            VALUES(?,?,?)
        """, (token, row["id"], now()))

    return {
        "token": token,
        "user": public_user(dict(row))
    }


@app.get("/api/me")
def me(authorization: Optional[str] = Header(None)):
    return {
        "user": public_user(user_from_header(authorization))
    }


@app.post("/api/logout")
def logout(authorization: Optional[str] = Header(None)):
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()

        with db() as c:
            c.execute(
                "DELETE FROM sessions WHERE token=?",
                (token,)
            )

    return {"ok": True}


# --------------------------------------------------
# PHOTO AND VIDEO UPLOAD
# --------------------------------------------------

@app.post("/api/upload")
async def upload(
    file: UploadFile = File(...),
    authorization: Optional[str] = Header(None)
):
    user_from_header(authorization)

    ext = Path(file.filename or "").suffix.lower()

    allowed = {
        ".jpg", ".jpeg", ".png", ".webp", ".gif",
        ".mp4", ".webm", ".mov"
    }

    if ext not in allowed:
        raise HTTPException(
            400,
            "Only JPG, PNG, WEBP, GIF, MP4, WEBM and MOV files are allowed"
        )

    content = await file.read(50 * 1024 * 1024 + 1)

    if len(content) > 50 * 1024 * 1024:
        raise HTTPException(413, "File must be 50 MB or smaller")

    if not content:
        raise HTTPException(400, "The selected file is empty")

    filename = secrets.token_hex(16) + ext
    (UPLOAD_DIR / filename).write_bytes(content)

    media_type = (
        "video"
        if ext in {".mp4", ".webm", ".mov"}
        else "image"
    )

    return {
        "url": f"/uploads/{filename}",
        "media_type": media_type
    }


# --------------------------------------------------
# POSTS AND FEED
# --------------------------------------------------

@app.post("/api/posts")
def create_post(
    data: PostIn,
    authorization: Optional[str] = Header(None)
):
    user = user_from_header(authorization)

    if not data.body.strip() and not data.media_url.strip():
        raise HTTPException(
            400,
            "Write something or add a photo/video"
        )

    media_type = (
        data.media_type
        if data.media_type in ("text", "image", "video")
        else "text"
    )

    with db() as c:
        cur = c.execute("""
            INSERT INTO posts(
                user_id,body,media_url,media_type,created_at
            )
            VALUES(?,?,?,?,?)
        """, (
            user["id"],
            data.body.strip(),
            data.media_url.strip(),
            media_type,
            now()
        ))

    return {
        "id": cur.lastrowid,
        "ok": True
    }


def post_dict(c, post, viewer_id=None):
    author = c.execute(
        "SELECT * FROM users WHERE id=?",
        (post["user_id"],)
    ).fetchone()

    likes = c.execute(
        "SELECT COUNT(*) n FROM likes WHERE post_id=?",
        (post["id"],)
    ).fetchone()["n"]

    comments = c.execute(
        "SELECT COUNT(*) n FROM comments WHERE post_id=?",
        (post["id"],)
    ).fetchone()["n"]

    liked = bool(
        viewer_id and c.execute(
            "SELECT 1 FROM likes WHERE post_id=? AND user_id=?",
            (post["id"], viewer_id)
        ).fetchone()
    )

    return {
        "id": post["id"],
        "body": post["body"],
        "media_url": post["media_url"],
        "media_type": post["media_type"],
        "created_at": post["created_at"],
        "author": public_user(dict(author)),
        "likes": likes,
        "comments": comments,
        "liked": liked
    }


@app.get("/api/feed")
def feed(
    kind: str = "all",
    authorization: Optional[str] = Header(None)
):
    viewer = None

    try:
        viewer = user_from_header(authorization)["id"] if authorization else None
    except HTTPException:
        viewer = None

    with db() as c:
        if kind == "following" and viewer:
            rows = c.execute("""
                SELECT p.*
                FROM posts p
                JOIN follows f ON f.following_id=p.user_id
                WHERE f.follower_id=?
                ORDER BY p.id DESC
                LIMIT 100
            """, (viewer,)).fetchall()

        elif kind == "reels":
            rows = c.execute("""
                SELECT * FROM posts
                WHERE media_type='video'
                ORDER BY id DESC
                LIMIT 100
            """).fetchall()

        else:
            rows = c.execute("""
                SELECT * FROM posts
                ORDER BY id DESC
                LIMIT 100
            """).fetchall()

        return {
            "posts": [
                post_dict(c, dict(p), viewer)
                for p in rows
            ]
        }


@app.post("/api/posts/{post_id}/like")
def like(
    post_id: int,
    authorization: Optional[str] = Header(None)
):
    user = user_from_header(authorization)

    with db() as c:
        exists_post = c.execute(
            "SELECT id FROM posts WHERE id=?",
            (post_id,)
        ).fetchone()

        if not exists_post:
            raise HTTPException(404, "Post not found")

        exists = c.execute("""
            SELECT 1 FROM likes
            WHERE user_id=? AND post_id=?
        """, (user["id"], post_id)).fetchone()

        if exists:
            c.execute("""
                DELETE FROM likes
                WHERE user_id=? AND post_id=?
            """, (user["id"], post_id))
        else:
            c.execute("""
                INSERT INTO likes(user_id,post_id,created_at)
                VALUES(?,?,?)
            """, (user["id"], post_id, now()))

        count = c.execute(
            "SELECT COUNT(*) n FROM likes WHERE post_id=?",
            (post_id,)
        ).fetchone()["n"]

    return {
        "liked": not bool(exists),
        "likes": count
    }


@app.delete("/api/posts/{post_id}")
def delete_post(
    post_id: int,
    authorization: Optional[str] = Header(None)
):
    user = user_from_header(authorization)

    with db() as c:
        row = c.execute(
            "SELECT user_id FROM posts WHERE id=?",
            (post_id,)
        ).fetchone()

        if not row:
            raise HTTPException(404, "Post not found")

        if row["user_id"] != user["id"] and user["role"] != "admin":
            raise HTTPException(
                403,
                "You can delete only your own posts"
            )

        c.execute(
            "DELETE FROM posts WHERE id=?",
            (post_id,)
        )

    return {"ok": True}


# --------------------------------------------------
# COMMENTS
# --------------------------------------------------

@app.get("/api/posts/{post_id}/comments")
def get_comments(post_id: int):
    with db() as c:
        exists = c.execute(
            "SELECT id FROM posts WHERE id=?",
            (post_id,)
        ).fetchone()

        if not exists:
            raise HTTPException(404, "Post not found")

        rows = c.execute("""
            SELECT cm.*,u.name,u.role
            FROM comments cm
            JOIN users u ON u.id=cm.user_id
            WHERE cm.post_id=?
            ORDER BY cm.id ASC
        """, (post_id,)).fetchall()

    return {
        "comments": [dict(r) for r in rows]
    }


@app.post("/api/posts/{post_id}/comments")
def add_comment(
    post_id: int,
    data: CommentIn,
    authorization: Optional[str] = Header(None)
):
    user = user_from_header(authorization)
    body = data.body.strip()

    if not body:
        raise HTTPException(400, "Comment cannot be empty")

    with db() as c:
        exists = c.execute(
            "SELECT id FROM posts WHERE id=?",
            (post_id,)
        ).fetchone()

        if not exists:
            raise HTTPException(404, "Post not found")

        cur = c.execute("""
            INSERT INTO comments(user_id,post_id,body,created_at)
            VALUES(?,?,?,?)
        """, (user["id"], post_id, body, now()))

    return {
        "id": cur.lastrowid,
        "ok": True
    }


# --------------------------------------------------
# FIND PEOPLE AND FOLLOW
# --------------------------------------------------

@app.get("/api/users")
def users(
    q: str = "",
    authorization: Optional[str] = Header(None)
):
    user_from_header(authorization)
    q = q.strip()[:100]

    with db() as c:
        rows = c.execute("""
            SELECT *
            FROM users
            WHERE name LIKE ?
               OR village LIKE ?
               OR district LIKE ?
            ORDER BY id DESC
            LIMIT 50
        """, (
            f"%{q}%",
            f"%{q}%",
            f"%{q}%"
        )).fetchall()

    return {
        "users": [
            public_user(dict(r))
            for r in rows
        ]
    }


@app.post("/api/users/{user_id}/follow")
def follow(
    user_id: int,
    authorization: Optional[str] = Header(None)
):
    user = user_from_header(authorization)

    if user["id"] == user_id:
        raise HTTPException(400, "You cannot follow yourself")

    with db() as c:
        exists_user = c.execute(
            "SELECT id FROM users WHERE id=?",
            (user_id,)
        ).fetchone()

        if not exists_user:
            raise HTTPException(404, "User not found")

        exists = c.execute("""
            SELECT 1 FROM follows
            WHERE follower_id=? AND following_id=?
        """, (user["id"], user_id)).fetchone()

        if exists:
            c.execute("""
                DELETE FROM follows
                WHERE follower_id=? AND following_id=?
            """, (user["id"], user_id))
        else:
            c.execute("""
                INSERT INTO follows(
                    follower_id,following_id,created_at
                )
                VALUES(?,?,?)
            """, (user["id"], user_id, now()))

    return {
        "following": not bool(exists)
    }


# --------------------------------------------------
# USER PROFILE
# --------------------------------------------------

@app.get("/api/profile/{user_id}")
def profile(
    user_id: int,
    authorization: Optional[str] = Header(None)
):
    viewer = user_from_header(authorization)

    with db() as c:
        user = c.execute(
            "SELECT * FROM users WHERE id=?",
            (user_id,)
        ).fetchone()

        if not user:
            raise HTTPException(404, "Profile not found")

        posts = c.execute("""
            SELECT * FROM posts
            WHERE user_id=?
            ORDER BY id DESC
            LIMIT 50
        """, (user_id,)).fetchall()

        followers = c.execute(
            "SELECT COUNT(*) n FROM follows WHERE following_id=?",
            (user_id,)
        ).fetchone()["n"]

        following = c.execute(
            "SELECT COUNT(*) n FROM follows WHERE follower_id=?",
            (user_id,)
        ).fetchone()["n"]

        return {
            "user": public_user(dict(user)),
            "posts": [
                post_dict(c, dict(p), viewer["id"])
                for p in posts
            ],
            "followers": followers,
            "following": following
        }


@app.put("/api/profile")
def update_profile(
    data: ProfileUpdateIn,
    authorization: Optional[str] = Header(None)
):
    user = user_from_header(authorization)
    name = data.name.strip()

    if len(name) < 2:
        raise HTTPException(400, "Name must contain at least 2 characters")

    with db() as c:
        c.execute("""
            UPDATE users
            SET name=?, village=?, district=?, state=?, bio=?
            WHERE id=?
        """, (
            name,
            data.village.strip(),
            data.district.strip(),
            data.state.strip(),
            data.bio.strip(),
            user["id"]
        ))

        row = c.execute(
            "SELECT * FROM users WHERE id=?",
            (user["id"],)
        ).fetchone()

    return {
        "user": public_user(dict(row)),
        "ok": True
    }


# --------------------------------------------------
# GROUPS / COMMUNITIES
# --------------------------------------------------

@app.get("/api/groups")
def groups(authorization: Optional[str] = Header(None)):
    user_from_header(authorization)

    with db() as c:
        rows = c.execute("""
            SELECT
                g.*,
                u.name creator,
                (
                    SELECT COUNT(*)
                    FROM group_members gm
                    WHERE gm.group_id=g.id
                ) members
            FROM groups_table g
            JOIN users u ON u.id=g.creator_id
            ORDER BY g.id DESC
        """).fetchall()

    return {
        "groups": [dict(r) for r in rows]
    }


@app.post("/api/groups")
def create_group(
    data: GroupIn,
    authorization: Optional[str] = Header(None)
):
    user = user_from_header(authorization)
    name = data.name.strip()

    if len(name) < 2:
        raise HTTPException(
            400,
            "Community name must contain at least 2 characters"
        )

    with db() as c:
        cur = c.execute("""
            INSERT INTO groups_table(
                name,description,creator_id,created_at
            )
            VALUES(?,?,?,?)
        """, (
            name,
            data.description.strip(),
            user["id"],
            now()
        ))

        group_id = cur.lastrowid

        c.execute("""
            INSERT INTO group_members(group_id,user_id,created_at)
            VALUES(?,?,?)
        """, (group_id, user["id"], now()))

    return {
        "id": group_id,
        "ok": True
    }


@app.post("/api/groups/{group_id}/join")
def join_group(
    group_id: int,
    authorization: Optional[str] = Header(None)
):
    user = user_from_header(authorization)

    with db() as c:
        exists = c.execute(
            "SELECT id FROM groups_table WHERE id=?",
            (group_id,)
        ).fetchone()

        if not exists:
            raise HTTPException(404, "Group not found")

        c.execute("""
            INSERT OR IGNORE INTO group_members(
                group_id,user_id,created_at
            )
            VALUES(?,?,?)
        """, (group_id, user["id"], now()))

    return {"joined": True}


# --------------------------------------------------
# PRIVATE MESSAGES
# --------------------------------------------------

@app.get("/api/messages/{other_id}")
def get_messages(
    other_id: int,
    authorization: Optional[str] = Header(None)
):
    user = user_from_header(authorization)

    if other_id == user["id"]:
        raise HTTPException(400, "You cannot open a chat with yourself")

    with db() as c:
        exists = c.execute(
            "SELECT id FROM users WHERE id=?",
            (other_id,)
        ).fetchone()

        if not exists:
            raise HTTPException(404, "User not found")

        rows = c.execute("""
            SELECT
                m.*,
                s.name sender_name,
                r.name receiver_name
            FROM messages m
            JOIN users s ON s.id=m.sender_id
            JOIN users r ON r.id=m.receiver_id
            WHERE
                (sender_id=? AND receiver_id=?)
                OR
                (sender_id=? AND receiver_id=?)
            ORDER BY id ASC
            LIMIT 200
        """, (
            user["id"], other_id,
            other_id, user["id"]
        )).fetchall()

    return {
        "messages": [dict(r) for r in rows]
    }


@app.post("/api/messages")
def send_message(
    data: MessageIn,
    authorization: Optional[str] = Header(None)
):
    user = user_from_header(authorization)
    body = data.body.strip()

    if not body:
        raise HTTPException(400, "Message cannot be empty")

    if data.receiver_id == user["id"]:
        raise HTTPException(400, "You cannot message yourself")

    with db() as c:
        exists = c.execute(
            "SELECT id FROM users WHERE id=?",
            (data.receiver_id,)
        ).fetchone()

        if not exists:
            raise HTTPException(404, "User not found")

        cur = c.execute("""
            INSERT INTO messages(
                sender_id,receiver_id,body,created_at
            )
            VALUES(?,?,?,?)
        """, (
            user["id"],
            data.receiver_id,
            body,
            now()
        ))

    return {
        "id": cur.lastrowid,
        "ok": True
    }


# --------------------------------------------------
# ADMIN PANEL
# --------------------------------------------------

@app.get("/api/admin/stats")
def admin_stats(authorization: Optional[str] = Header(None)):
    require_admin(authorization)

    with db() as c:
        return {
            "users": c.execute(
                "SELECT COUNT(*) n FROM users"
            ).fetchone()["n"],

            "posts": c.execute(
                "SELECT COUNT(*) n FROM posts"
            ).fetchone()["n"],

            "groups": c.execute(
                "SELECT COUNT(*) n FROM groups_table"
            ).fetchone()["n"]
        }


@app.post("/api/admin/make-me")
def make_me_admin(
    data: AdminSetupIn,
    authorization: Optional[str] = Header(None)
):
    user = user_from_header(authorization)
    setup_key = os.getenv("ADMIN_SETUP_KEY", "")

    if not setup_key:
        raise HTTPException(
            503,
            "Admin setup is disabled. Add ADMIN_SETUP_KEY in Render environment variables."
        )

    if not secrets.compare_digest(data.setup_key, setup_key):
        raise HTTPException(403, "Admin setup key is incorrect")

    with db() as c:
        count = c.execute("""
            SELECT COUNT(*) n
            FROM users
            WHERE role='admin'
        """).fetchone()["n"]

        if count:
            raise HTTPException(
                403,
                "An admin account already exists"
            )

        c.execute(
            "UPDATE users SET role='admin' WHERE id=?",
            (user["id"],)
        )

    return {
        "ok": True,
        "message": "This account is now admin. Keep your password private."
    }


@app.get("/api/admin/users")
def admin_users(authorization: Optional[str] = Header(None)):
    require_admin(authorization)

    with db() as c:
        rows = c.execute("""
            SELECT id,name,mobile,role,verified,created_at
            FROM users
            ORDER BY id DESC
        """).fetchall()

    return {
        "users": [dict(r) for r in rows]
    }


@app.post("/api/admin/verify/{user_id}")
def verify_user(
    user_id: int,
    authorization: Optional[str] = Header(None)
):
    require_admin(authorization)

    with db() as c:
        cur = c.execute(
            "UPDATE users SET verified=1 WHERE id=?",
            (user_id,)
        )

        if cur.rowcount == 0:
            raise HTTPException(404, "User not found")

    return {"ok": True}
