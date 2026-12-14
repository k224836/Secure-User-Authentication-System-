"""Shared encryption, password hashing, and JSON storage helpers."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet

BASE_DIR = Path(__file__).resolve().parent
KEY_FILE = BASE_DIR / "secret.key"
USERS_FILE = BASE_DIR / "users.json"
TOKENS_FILE = BASE_DIR / "token_store.json"
DATA_LOCK = threading.RLock()
PBKDF2_ITERATIONS = 600_000


def load_or_create_key() -> bytes:
    """Load the local demo key, creating it once when necessary."""
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return KEY_FILE.read_bytes().strip()
    else:
        key = Fernet.generate_key()
        with os.fdopen(fd, "wb") as key_file:
            key_file.write(key)
        return key


cipher = Fernet(load_or_create_key())


def encrypt_data(data: str | bytes) -> bytes:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return cipher.encrypt(raw)


def decrypt_data(encrypted: bytes) -> str:
    return cipher.decrypt(encrypted).decode("utf-8")


def load_json(filename: str) -> dict[str, Any]:
    path = USERS_FILE if filename == "users.json" else TOKENS_FILE
    try:
        with path.open("r", encoding="utf-8") as file:
            value = json.load(file)
            return value if isinstance(value, dict) else {}
    except FileNotFoundError:
        return {}
    except (json.JSONDecodeError, OSError):
        return {}


def save_json(filename: str, data: dict[str, Any]) -> None:
    path = USERS_FILE if filename == "users.json" else TOKENS_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=2)
        file.write("\n")
    os.replace(temporary, path)


def make_password_record(password: str, role: str = "user") -> dict[str, str]:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return {
        "salt": base64.b64encode(salt).decode("ascii"),
        "password_hash": base64.b64encode(digest).decode("ascii"),
        "role": role,
    }


def verify_password(password: str, record: dict[str, str]) -> bool:
    try:
        salt = base64.b64decode(record["salt"], validate=True)
        expected = base64.b64decode(record["password_hash"], validate=True)
    except (KeyError, ValueError, TypeError):
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return secrets.compare_digest(actual, expected)
