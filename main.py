import base64
import hashlib
import hmac
import json
import os
import io
import cloudinary
import cloudinary.uploader
import secrets
from datetime import datetime
from pathlib import Path
from typing import Optional

try:
    import firebase_admin  # type: ignore[import-not-found]
    from firebase_admin import credentials, firestore  # type: ignore[import-not-found]
except ModuleNotFoundError:
    firebase_admin = None
    credentials = None
    firestore = None
from fastapi import FastAPI, File, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

# --------------------------------------------------
# KRISHICIRCLE - FIRESTORE BACKEND
# All core application records are stored in Cloud Firestore.
# --------------------------------------------------

BASE = Path(__file__).resolve().parent
UPLOAD_DIR = BASE / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

FRONTEND_URL = os.getenv(
    "FRONTEND_URL",
    "https://krishicircle-frontend.onrender.com"
).rstrip("/")

# --------------------------------------------------
# CLOUDINARY CONFIGURATION
# --------------------------------------------------

def cloudinary_ready():
    return all([
        os.getenv("CLOUDINARY_CLOUD_NAME"),
        os.getenv("CLOUDINARY_API_KEY"),
        os.getenv("CLOUDINARY_API_SECRET"),
    ])


def configure_cloudinary():
    if not cloudinary_ready():
        raise HTTPException(
            status_code=503,
            detail="Cloudinary is not configured. Check Render environment variables."
        )

    cloudinary.config(
        cloud_name=os.getenv("CLOUDINARY_CLOUD_NAME"),
        api_key=os.getenv("CLOUDINARY_API_KEY"),
        api_secret=os.getenv("CLOUDINARY_API_SECRET"),
        secure=True,
    )

app = FastAPI(title="KrishiCircle API", version="2.0.0")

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
        FRONTEND_URL,
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/uploads", StaticFiles(directory=str(UPLOAD_DIR)), name="uploads")

_firestore = None
_firebase_error = None


def init_firebase():
    """Initialize Firebase Admin using a Render env var or local key file."""
    global _firestore, _firebase_error
    if _firestore is not None:
        return _firestore

    if firebase_admin is None or credentials is None or firestore is None:
        raise HTTPException(
            status_code=503,
            detail="Firebase Admin SDK is missing. Install the firebase-admin package.",
        )

    try:
        if firebase_admin._apps:
            _firestore = firestore.client()
            return _firestore

        b64_key = os.getenv("FIREBASE_SERVICE_ACCOUNT_BASE64", "").strip()
        json_key = os.getenv("FIREBASE_SERVICE_ACCOUNT_JSON", "").strip()
        key_path = os.getenv("GOOGLE_APPLICATION_CREDENTIALS", "").strip()

        if b64_key:
            info = json.loads(base64.b64decode(b64_key).decode("utf-8"))
            cred = credentials.Certificate(info)
        elif json_key:
            cred = credentials.Certificate(json.loads(json_key))
        elif key_path and Path(key_path).is_file():
            cred = credentials.Certificate(key_path)
        else:
            raise RuntimeError(
                "Firebase credentials missing. Add FIREBASE_SERVICE_ACCOUNT_BASE64 "
                "to Render Environment Variables."
            )

        firebase_admin.initialize_app(cred)
        _firestore = firestore.client()
        _firebase_error = None
        return _firestore
    except Exception as exc:
        _firebase_error = str(exc)
        raise HTTPException(
            status_code=503,
            detail="Firebase connection is not ready. Check Render environment variable FIREBASE_SERVICE_ACCOUNT_BASE64."
        )


def fs():
    return init_firebase()


def now():
    return datetime.utcnow().isoformat(timespec="seconds") + "Z"


def as_dict(doc):
    data = doc.to_dict() or {}
    data["id"] = int(doc.id) if doc.id.isdigit() else doc.id
    return data


def collection_docs(name):
    return [as_dict(d) for d in fs().collection(name).stream()]


def get_doc(name, doc_id):
    snap = fs().collection(name).document(str(doc_id)).get()
    return as_dict(snap) if snap.exists else None


def new_id(counter_name):
    """Generate a monotonically increasing integer ID safely across instances."""
    db = fs()
    ref = db.collection("_counters").document(counter_name)
    transaction = db.transaction()

    @firestore.transactional
    def increment(txn):
        snap = ref.get(transaction=txn)
        current = int((snap.to_dict() or {}).get("value", 0)) if snap.exists else 0
        value = current + 1
        txn.set(ref, {"value": value})
        return value

    return increment(transaction)


def normalize_mobile(value: str) -> str:
    digits = "".join(ch for ch in str(value or "") if ch.isdigit())
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    return digits


def hash_password(password: str):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 180000
    )
    return salt.hex() + "$" + digest.hex()


def verify_password(password, stored):
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        test = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 180000
        )
        return hmac.compare_digest(test.hex(), digest_hex)
    except (ValueError, TypeError, AttributeError):
        return False


def public_user(user):
    if not user:
        return None
    return {
        "id": user.get("id"),
        "name": user.get("name", ""),
        "role": user.get("role", "farmer"),
        "village": user.get("village", ""),
        "district": user.get("district", ""),
        "state": user.get("state", ""),
        "bio": user.get("bio", ""),
        "verified": bool(user.get("verified", False)),
        "created_at": user.get("created_at", ""),
    }


def current_user(authorization: Optional[str]):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Please login")
    token = authorization.split(" ", 1)[1].strip()
    session = get_doc("sessions", token)
    if not session:
        raise HTTPException(401, "Session expired. Please login again.")
    user = get_doc("users", session.get("user_id"))
    if not user:
        fs().collection("sessions").document(token).delete()
        raise HTTPException(401, "Session expired. Please login again.")
    return user


def user_from_header(authorization):
    return current_user(authorization)


def require_admin(authorization):
    user = user_from_header(authorization)
    if user.get("role") != "admin":
        raise HTTPException(403, "Admin access only")
    return user


def find_user_by_mobile(mobile):
    docs = fs().collection("users").where("mobile", "==", mobile).limit(1).stream()
    for doc in docs:
        return as_dict(doc)
    return None


def post_dict(post, viewer_id=None):
    author = get_doc("users", post.get("user_id"))
    if not author:
        author = {"id": post.get("user_id"), "name": "Former member", "role": "farmer"}
    db = fs()
    likes = list(db.collection("likes").where("post_id", "==", int(post["id"])).stream())
    comments = list(db.collection("comments").where("post_id", "==", int(post["id"])).stream())
    liked = False
    if viewer_id is not None:
        liked = db.collection("likes").document(f"{viewer_id}_{post['id']}").get().exists
    return {
        "id": int(post["id"]),
        "body": post.get("body", ""),
        "media_url": post.get("media_url", ""),
        "media_type": post.get("media_type", "text"),
        "created_at": post.get("created_at", ""),
        "author": public_user(author),
        "likes": len(likes),
        "comments": len(comments),
        "liked": liked,
    }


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
    body: str = Field(default="", max_length=2000)
    media_url: str = Field(default="", max_length=500)
    media_type: str = Field(default="text", max_length=20)
    location_lat: Optional[float] = None
    location_lng: Optional[float] = None
    location_label: str = Field(default="", max_length=250)


class AdminSetupIn(BaseModel):
    setup_key: str = Field(min_length=12, max_length=200)


# --------------------------------------------------
# HOME AND HEALTH
# --------------------------------------------------

@app.get("/")
def home():
    return {
        "status": "ok",
        "service": "KrishiCircle Backend API",
        "message": "Backend is running. Open the frontend to use KrishiCircle.",
        "frontend": FRONTEND_URL,
        "health": "/api/health",
        "api_docs": "/docs",
    }


@app.get("/api/health")
def health():
    try:
        db = fs()
        # A lightweight read confirms the Firestore connection and credentials.
        db.collection("_system").document("health").set(
            {"service": "KrishiCircle", "checked_at": now()}, merge=True
        )
        return {"status": "ok", "service": "KrishiCircle", "firestore": "connected"}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(503, f"Firestore health check failed: {str(exc)[:180]}")


# --------------------------------------------------
# REGISTER AND LOGIN
# --------------------------------------------------

@app.post("/api/register")
def register(data: RegisterIn):
    db = fs()
    if find_user_by_mobile(data.mobile):
        raise HTTPException(409, "This mobile number is already registered. Please login.")

    uid = new_id("users")
    user = {
        "id": uid,
        "name": data.name,
        "mobile": data.mobile,
        "password_hash": hash_password(data.password),
        "role": data.role,
        "village": data.village.strip(),
        "district": data.district.strip(),
        "state": data.state.strip(),
        "bio": "",
        "verified": False,
        "created_at": now(),
    }
    db.collection("users").document(str(uid)).set(user)

    token = secrets.token_urlsafe(32)
    db.collection("sessions").document(token).set({
        "user_id": uid,
        "created_at": now(),
    })
    return {"token": token, "user": public_user(user)}


@app.post("/api/login")
def login(data: LoginIn):
    mobile = normalize_mobile(data.mobile)
    if len(mobile) != 10:
        raise HTTPException(400, "Enter a valid 10-digit mobile number")
    user = find_user_by_mobile(mobile)
    if not user or not verify_password(data.password, user.get("password_hash")):
        raise HTTPException(401, "Mobile number or password is incorrect")
    token = secrets.token_urlsafe(32)
    fs().collection("sessions").document(token).set({
        "user_id": user["id"],
        "created_at": now(),
    })
    return {"token": token, "user": public_user(user)}


@app.get("/api/me")
def me(authorization: Optional[str] = Header(None)):
    return {"user": public_user(user_from_header(authorization))}


@app.post("/api/logout")
def logout(authorization: Optional[str] = Header(None)):
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        fs().collection("sessions").document(token).delete()
    return {"ok": True}



# --------------------------------------------------
# PHOTO AND VIDEO UPLOAD - CLOUDINARY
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

    media_type = (
        "video"
        if ext in {".mp4", ".webm", ".mov"}
        else "image"
    )

    try:
        configure_cloudinary()

        result = cloudinary.uploader.upload(
            io.BytesIO(content),
            resource_type="auto",
            folder="krishicircle",
        )

        secure_url = result.get("secure_url")

        if not secure_url:
            raise RuntimeError("Cloudinary did not return a secure URL")

        return {
            "url": secure_url,
            "media_type": media_type
        }

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=502,
            detail="Media upload failed. Please try again."
        )


# --------------------------------------------------
# POSTS AND FEED
# --------------------------------------------------

@app.post("/api/posts")
def create_post(data: PostIn, authorization: Optional[str] = Header(None)):
    user = user_from_header(authorization)
    if not data.body.strip() and not data.media_url.strip():
        raise HTTPException(400, "Write something or add a photo/video")
    media_type = data.media_type if data.media_type in ("text", "image", "video") else "text"
    pid = new_id("posts")
    post = {
        "id": pid,
        "user_id": user["id"],
        "body": data.body.strip(),
        "media_url": data.media_url.strip(),
        "media_type": media_type,
        "created_at": now(),
    }
    fs().collection("posts").document(str(pid)).set(post)
    return {"id": pid, "ok": True}


@app.get("/api/feed")
def feed(kind: str = "all", authorization: Optional[str] = Header(None)):
    viewer_id = None
    if authorization:
        try:
            viewer_id = user_from_header(authorization)["id"]
        except HTTPException:
            viewer_id = None
    posts = collection_docs("posts")
    if kind == "following" and viewer_id is not None:
        following = {
            int(d.get("following_id"))
            for d in collection_docs("follows")
            if int(d.get("follower_id", -1)) == int(viewer_id)
        }
        posts = [p for p in posts if int(p.get("user_id", -1)) in following]
    elif kind == "reels":
        posts = [p for p in posts if p.get("media_type") == "video"]
    posts.sort(key=lambda p: p.get("created_at", ""), reverse=True)
    return {"posts": [post_dict(p, viewer_id) for p in posts[:100]]}


@app.post("/api/posts/{post_id}/like")
def like(post_id: int, authorization: Optional[str] = Header(None)):
    user = user_from_header(authorization)
    if not get_doc("posts", post_id):
        raise HTTPException(404, "Post not found")
    ref = fs().collection("likes").document(f"{user['id']}_{post_id}")
    snap = ref.get()
    if snap.exists:
        ref.delete()
        liked = False
    else:
        ref.set({"user_id": user["id"], "post_id": post_id, "created_at": now()})
        liked = True
    count = len(list(fs().collection("likes").where("post_id", "==", post_id).stream()))
    return {"liked": liked, "likes": count}


@app.delete("/api/posts/{post_id}")
def delete_post(post_id: int, authorization: Optional[str] = Header(None)):
    user = user_from_header(authorization)
    post = get_doc("posts", post_id)
    if not post:
        raise HTTPException(404, "Post not found")
    if int(post["user_id"]) != int(user["id"]) and user.get("role") != "admin":
        raise HTTPException(403, "You can delete only your own posts")
    db = fs()
    db.collection("posts").document(str(post_id)).delete()
    for name in ("likes", "comments"):
        for doc in db.collection(name).where("post_id", "==", post_id).stream():
            doc.reference.delete()
    return {"ok": True}


# --------------------------------------------------
# COMMENTS
# --------------------------------------------------

@app.get("/api/posts/{post_id}/comments")
def get_comments(post_id: int):
    if not get_doc("posts", post_id):
        raise HTTPException(404, "Post not found")
    rows = collection_docs("comments")
    rows = [r for r in rows if int(r.get("post_id", -1)) == post_id]
    rows.sort(key=lambda r: r.get("created_at", ""))
    result = []
    for row in rows:
        author = get_doc("users", row.get("user_id")) or {}
        result.append({
            "id": row["id"],
            "user_id": row.get("user_id"),
            "post_id": row.get("post_id"),
            "body": row.get("body", ""),
            "created_at": row.get("created_at", ""),
            "name": author.get("name", "Member"),
            "role": author.get("role", "farmer"),
        })
    return {"comments": result}


@app.post("/api/posts/{post_id}/comments")
def add_comment(post_id: int, data: CommentIn, authorization: Optional[str] = Header(None)):
    user = user_from_header(authorization)
    body = data.body.strip()
    if not body:
        raise HTTPException(400, "Comment cannot be empty")
    if not get_doc("posts", post_id):
        raise HTTPException(404, "Post not found")
    cid = new_id("comments")
    fs().collection("comments").document(str(cid)).set({
        "id": cid,
        "user_id": user["id"],
        "post_id": post_id,
        "body": body,
        "created_at": now(),
    })
    return {"id": cid, "ok": True}


# --------------------------------------------------
# FIND PEOPLE AND FOLLOW
# --------------------------------------------------

@app.get("/api/users")
def users(q: str = "", authorization: Optional[str] = Header(None)):
    user_from_header(authorization)
    query = q.strip().lower()[:100]
    rows = collection_docs("users")
    rows = [
        u for u in rows
        if not query or query in str(u.get("name", "")).lower()
        or query in str(u.get("village", "")).lower()
        or query in str(u.get("district", "")).lower()
    ]
    rows.sort(key=lambda u: int(u.get("id", 0)), reverse=True)
    follows = collection_docs("follows")
    viewer_id = int(user_from_header(authorization)["id"])
    result = []
    for item in rows[:50]:
        uid = int(item["id"])
        public = public_user(item)
        public["is_following"] = any(
            int(f.get("follower_id", -1)) == viewer_id
            and int(f.get("following_id", -1)) == uid for f in follows
        )
        public["followers"] = sum(1 for f in follows if int(f.get("following_id", -1)) == uid)
        public["following"] = sum(1 for f in follows if int(f.get("follower_id", -1)) == uid)
        result.append(public)
    return {"users": result}


@app.post("/api/users/{user_id}/follow")
def follow(user_id: int, authorization: Optional[str] = Header(None)):
    user = user_from_header(authorization)
    if int(user["id"]) == user_id:
        raise HTTPException(400, "You cannot follow yourself")
    if not get_doc("users", user_id):
        raise HTTPException(404, "User not found")
    ref = fs().collection("follows").document(f"{user['id']}_{user_id}")
    exists = ref.get().exists
    if exists:
        ref.delete()
    else:
        ref.set({
            "follower_id": user["id"],
            "following_id": user_id,
            "created_at": now(),
        })
    return {"following": not exists}


# --------------------------------------------------
# USER PROFILE
# --------------------------------------------------

@app.get("/api/profile/{user_id}")
def profile(user_id: int, authorization: Optional[str] = Header(None)):
    viewer = user_from_header(authorization)
    user = get_doc("users", user_id)
    if not user:
        raise HTTPException(404, "Profile not found")
    posts = [p for p in collection_docs("posts") if int(p.get("user_id", -1)) == user_id]
    posts.sort(key=lambda p: p.get("created_at", ""), reverse=True)
    follows = collection_docs("follows")
    followers = sum(1 for f in follows if int(f.get("following_id", -1)) == user_id)
    following = sum(1 for f in follows if int(f.get("follower_id", -1)) == user_id)
    is_following = any(
        int(f.get("follower_id", -1)) == int(viewer["id"])
        and int(f.get("following_id", -1)) == user_id
        for f in follows
    )
    is_followed_by = any(
        int(f.get("follower_id", -1)) == user_id
        and int(f.get("following_id", -1)) == int(viewer["id"])
        for f in follows
    )
    return {
        "user": public_user(user),
        "posts": [post_dict(p, viewer["id"]) for p in posts[:50]],
        "followers": followers,
        "following": following,
        "is_following": is_following,
        "is_followed_by": is_followed_by,
        "is_self": int(viewer["id"]) == user_id,
    }


@app.put("/api/profile")
def update_profile(data: ProfileUpdateIn, authorization: Optional[str] = Header(None)):
    user = user_from_header(authorization)
    name = data.name.strip()
    if len(name) < 2:
        raise HTTPException(400, "Name must contain at least 2 characters")
    updates = {
        "name": name,
        "village": data.village.strip(),
        "district": data.district.strip(),
        "state": data.state.strip(),
        "bio": data.bio.strip(),
    }
    fs().collection("users").document(str(user["id"])).update(updates)
    updated = get_doc("users", user["id"])
    return {"user": public_user(updated), "ok": True}


# --------------------------------------------------
# GROUPS / COMMUNITIES
# --------------------------------------------------

@app.get("/api/groups")
def groups(authorization: Optional[str] = Header(None)):
    user_from_header(authorization)
    db = fs()
    rows = collection_docs("groups")
    rows.sort(key=lambda g: int(g.get("id", 0)), reverse=True)
    result = []
    members = collection_docs("group_members")
    for group in rows:
        creator = get_doc("users", group.get("creator_id")) or {}
        count = sum(1 for m in members if int(m.get("group_id", -1)) == int(group["id"]))
        result.append({
            "id": group["id"],
            "name": group.get("name", ""),
            "description": group.get("description", ""),
            "creator_id": group.get("creator_id"),
            "created_at": group.get("created_at", ""),
            "creator": creator.get("name", "Member"),
            "members": count,
        })
    return {"groups": result}


@app.post("/api/groups")
def create_group(data: GroupIn, authorization: Optional[str] = Header(None)):
    user = user_from_header(authorization)
    name = data.name.strip()
    if len(name) < 2:
        raise HTTPException(400, "Community name must contain at least 2 characters")
    gid = new_id("groups")
    db = fs()
    db.collection("groups").document(str(gid)).set({
        "id": gid,
        "name": name,
        "description": data.description.strip(),
        "creator_id": user["id"],
        "created_at": now(),
    })
    db.collection("group_members").document(f"{gid}_{user['id']}").set({
        "group_id": gid,
        "user_id": user["id"],
        "created_at": now(),
    })
    return {"id": gid, "ok": True}


@app.post("/api/groups/{group_id}/join")
def join_group(group_id: int, authorization: Optional[str] = Header(None)):
    user = user_from_header(authorization)
    if not get_doc("groups", group_id):
        raise HTTPException(404, "Group not found")
    fs().collection("group_members").document(f"{group_id}_{user['id']}").set({
        "group_id": group_id,
        "user_id": user["id"],
        "created_at": now(),
    }, merge=True)
    return {"joined": True}


# --------------------------------------------------
# PRIVATE MESSAGES
# --------------------------------------------------

@app.get("/api/messages/inbox")
def message_inbox(authorization: Optional[str] = Header(None)):
    """Return one latest-message row per person in the current user's inbox."""
    user = user_from_header(authorization)
    uid = int(user["id"])
    rows = collection_docs("messages")
    conversations = {}
    for message in rows:
        sender_id = int(message.get("sender_id", -1))
        receiver_id = int(message.get("receiver_id", -1))
        if uid not in (sender_id, receiver_id):
            continue
        other_id = receiver_id if sender_id == uid else sender_id
        previous = conversations.get(other_id)
        if previous is None or message.get("created_at", "") > previous.get("created_at", ""):
            conversations[other_id] = message
    result = []
    for other_id, last in conversations.items():
        other = get_doc("users", other_id)
        if not other:
            continue
        result.append({
            "user": public_user(other),
            "last_message": last.get("body", "") or ("📍 Location" if last.get("message_type") == "location" else ("📷 Photo" if last.get("media_type") == "image" else ("🎥 Video" if last.get("media_type") == "video" else "Attachment"))),
            "last_message_at": last.get("created_at", ""),
            "last_sender_id": last.get("sender_id"),
        })
    result.sort(key=lambda row: row.get("last_message_at", ""), reverse=True)
    return {"conversations": result}


@app.get("/api/messages/{other_id}")
def get_messages(other_id: int, authorization: Optional[str] = Header(None)):
    user = user_from_header(authorization)
    if other_id == int(user["id"]):
        raise HTTPException(400, "You cannot open a chat with yourself")
    if not get_doc("users", other_id):
        raise HTTPException(404, "User not found")
    rows = collection_docs("messages")
    rows = [
        m for m in rows
        if (int(m.get("sender_id", -1)) == int(user["id"]) and int(m.get("receiver_id", -1)) == other_id)
        or (int(m.get("sender_id", -1)) == other_id and int(m.get("receiver_id", -1)) == int(user["id"]))
    ]
    rows.sort(key=lambda m: m.get("created_at", ""))
    rows = rows[-200:]
    result = []
    for message in rows:
        sender = get_doc("users", message.get("sender_id")) or {}
        receiver = get_doc("users", message.get("receiver_id")) or {}
        result.append({
            **message,
            "sender_name": sender.get("name", "Member"),
            "receiver_name": receiver.get("name", "Member"),
        })
    return {"messages": result}


@app.post("/api/messages")
def send_message(data: MessageIn, authorization: Optional[str] = Header(None)):
    user = user_from_header(authorization)
    body = data.body.strip()
    media_type = data.media_type if data.media_type in ("text", "image", "video") else "text"
    has_location = data.location_lat is not None and data.location_lng is not None
    if not body and not data.media_url and not has_location:
        raise HTTPException(400, "Write a message, attach a photo/video or share location")
    if data.receiver_id == int(user["id"]):
        raise HTTPException(400, "You cannot message yourself")
    if not get_doc("users", data.receiver_id):
        raise HTTPException(404, "User not found")
    mid = new_id("messages")
    fs().collection("messages").document(str(mid)).set({
        "id": mid,
        "sender_id": user["id"],
        "receiver_id": data.receiver_id,
        "body": body,
        "media_url": data.media_url.strip(),
        "media_type": media_type,
        "message_type": "location" if has_location else (media_type if data.media_url else "text"),
        "location_lat": data.location_lat if has_location else None,
        "location_lng": data.location_lng if has_location else None,
        "location_label": data.location_label.strip(),
        "created_at": now(),
    })
    return {"id": mid, "ok": True}


# --------------------------------------------------
# STORIES (24-HOUR FARMER STORIES)
# --------------------------------------------------

class StoryIn(BaseModel):
    media_url: str = Field(min_length=1, max_length=500)
    media_type: str = "image"
    caption: str = Field(default="", max_length=500)


@app.get("/api/stories")
def get_stories(authorization: Optional[str] = Header(None)):
    viewer = user_from_header(authorization)
    rows = collection_docs("stories")
    cutoff = datetime.utcnow().timestamp() - 24 * 60 * 60
    alive = []
    for story in rows:
        try:
            created = datetime.fromisoformat(str(story.get("created_at", "")).replace("Z", "+00:00")).timestamp()
        except Exception:
            continue
        if created >= cutoff:
            author = get_doc("users", story.get("user_id")) or {}
            likes = list(fs().collection("story_likes").where("story_id", "==", int(story["id"])).stream())
            alive.append({
                "id": int(story["id"]), "media_url": story.get("media_url", ""),
                "media_type": story.get("media_type", "image"), "caption": story.get("caption", ""),
                "created_at": story.get("created_at", ""), "author": public_user(author),
                "likes": len(likes), "liked": fs().collection("story_likes").document(f"{viewer['id']}_{story['id']}").get().exists,
            })
    alive.sort(key=lambda x: x.get("created_at", ""))
    grouped = {}
    for story in alive:
        uid = int(story["author"]["id"])
        if uid not in grouped:
            grouped[uid] = {"user": story["author"], "stories": []}
        grouped[uid]["stories"].append(story)
    result = list(grouped.values())
    result.sort(key=lambda x: (int(x["user"]["id"]) != int(viewer["id"]), x["stories"][-1]["created_at"]), reverse=False)
    return {"story_users": result}


@app.post("/api/stories")
def create_story(data: StoryIn, authorization: Optional[str] = Header(None)):
    user = user_from_header(authorization)
    if data.media_type not in ("image", "video"):
        raise HTTPException(400, "Story must be a photo or video")
    sid = new_id("stories")
    fs().collection("stories").document(str(sid)).set({
        "id": sid, "user_id": user["id"], "media_url": data.media_url.strip(),
        "media_type": data.media_type, "caption": data.caption.strip(), "created_at": now(),
    })
    return {"id": sid, "ok": True}


@app.post("/api/stories/{story_id}/like")
def like_story(story_id: int, authorization: Optional[str] = Header(None)):
    user = user_from_header(authorization)
    story = get_doc("stories", story_id)
    if not story:
        raise HTTPException(404, "Story not found")
    ref = fs().collection("story_likes").document(f"{user['id']}_{story_id}")
    if ref.get().exists:
        ref.delete(); liked = False
    else:
        ref.set({"user_id": user["id"], "story_id": story_id, "created_at": now()}); liked = True
    count = len(list(fs().collection("story_likes").where("story_id", "==", story_id).stream()))
    return {"liked": liked, "likes": count}


# --------------------------------------------------
# ADMIN PANEL
# --------------------------------------------------

@app.get("/api/admin/stats")
def admin_stats(authorization: Optional[str] = Header(None)):
    require_admin(authorization)
    return {
        "users": len(collection_docs("users")),
        "posts": len(collection_docs("posts")),
        "groups": len(collection_docs("groups")),
    }


@app.post("/api/admin/make-me")
def make_me_admin(data: AdminSetupIn, authorization: Optional[str] = Header(None)):
    user = user_from_header(authorization)
    setup_key = os.getenv("ADMIN_SETUP_KEY", "")
    if not setup_key:
        raise HTTPException(503, "Admin setup is disabled. Add ADMIN_SETUP_KEY in Render environment variables.")
    if not secrets.compare_digest(data.setup_key, setup_key):
        raise HTTPException(403, "Admin setup key is incorrect")
    admins = [u for u in collection_docs("users") if u.get("role") == "admin"]
    if admins:
        raise HTTPException(403, "An admin account already exists")
    fs().collection("users").document(str(user["id"])).update({"role": "admin"})
    return {"ok": True, "message": "This account is now admin. Keep your password private."}


@app.get("/api/admin/users")
def admin_users(authorization: Optional[str] = Header(None)):
    require_admin(authorization)
    rows = collection_docs("users")
    rows.sort(key=lambda u: int(u.get("id", 0)), reverse=True)
    return {
        "users": [{
            "id": u["id"],
            "name": u.get("name", ""),
            "mobile": u.get("mobile", ""),
            "role": u.get("role", "farmer"),
            "verified": bool(u.get("verified", False)),
            "created_at": u.get("created_at", ""),
        } for u in rows]
    }


@app.post("/api/admin/verify/{user_id}")
def verify_user(user_id: int, authorization: Optional[str] = Header(None)):
    require_admin(authorization)
    ref = fs().collection("users").document(str(user_id))
    if not ref.get().exists:
        raise HTTPException(404, "User not found")
    ref.update({"verified": True})
    return {"ok": True}
