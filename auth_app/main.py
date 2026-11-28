import hashlib
import hmac
import os
from pathlib import Path

import certifi
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from pymongo import MongoClient
from pymongo.errors import PyMongoError

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

MONGO_URI = os.getenv("MONGO_URI")
if not MONGO_URI:
    raise RuntimeError("MONGO_URI is not set in the environment")

client = MongoClient(
    MONGO_URI,
    tlsCAFile=certifi.where(),
    serverSelectionTimeoutMS=5000,
)

try:
    client.admin.command("ping")
    print("Server is live")
except PyMongoError as e:
    print("Could not reach mongodb server:", e)

app = FastAPI()
db = client["auth_db"]
users_collection = db["user_accounts"]


@app.get("/")
def root():
    return FileResponse(Path(__file__).resolve().parent / "index.html")


# --- Models ---
class UserAuthInput(BaseModel):
    email: str = Field(..., min_length=5)
    password: str = Field(..., min_length=10)


class UserPublic(BaseModel):
    id: str = Field(..., min_length=5)
    email: str = Field(..., min_length=5)


# --- Password Helpers ---
def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1,
    )
    return f"{salt.hex()}:{digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, digest_hex = stored_hash.split(":", 1)
        salt = bytes.fromhex(salt_hex)
        expected_digest = bytes.fromhex(digest_hex)
    except ValueError:
        return False

    actual_digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1,
    )
    return hmac.compare_digest(actual_digest, expected_digest)


# --- Routes ---
@app.post("/signup", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
def signup(payload: UserAuthInput):
    email = payload.email.strip().lower()

    if users_collection.find_one({"email": email}):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already registered",
        )

    user_doc = {
        "email": email,
        "password_hash": hash_password(payload.password),
    }

    result = users_collection.insert_one(user_doc)

    return UserPublic(
        id=str(result.inserted_id),
        email=email,
    )

@app.post("/login", response_model=UserPublic)
def login(payload: UserAuthInput):
    email = payload.email.strip().lower()
    user = users_collection.find_one({"email": email})

    if not user or not verify_password(payload.password, user.get("password_hash", "")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    return UserPublic(
        id=str(user["_id"]),
        email=user["email"],
    )