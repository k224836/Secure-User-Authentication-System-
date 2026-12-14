"""Threaded TCP authentication server."""

from __future__ import annotations

import json
import secrets
import socket
import struct
import threading
import time
from typing import Any

from utils import DATA_LOCK, decrypt_data, encrypt_data, load_json, make_password_record, save_json, verify_password

HOST = "127.0.0.1"
PORT = 65432
MAX_MESSAGE_SIZE = 1_048_576


def _recv_exact(conn: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = conn.recv(size - len(chunks))
        if not chunk:
            raise ConnectionError("Client disconnected")
        chunks.extend(chunk)
    return bytes(chunks)


def handle_action(data: dict[str, Any]) -> dict[str, Any]:
    action = data.get("action")
    username = str(data.get("username", "")).strip()
    password = data.get("password", "")

    with DATA_LOCK:
        users = load_json("users.json")
        tokens = load_json("token_store.json")

        if action == "register":
            if not username or not isinstance(password, str) or len(password) < 8:
                return {"status": "error", "message": "Use a username and a password of at least 8 characters."}
            if username in users:
                return {"status": "error", "message": "User already exists."}
            # Public registration always creates a standard user; roles cannot be self-assigned.
            users[username] = make_password_record(password, "user")
            save_json("users.json", users)
            return {"status": "success", "message": "Registration successful. You can now log in."}

        if action == "login":
            record = users.get(username)
            if not isinstance(record, dict) or not isinstance(password, str) or not verify_password(password, record):
                return {"status": "error", "message": "Invalid username or password."}
            token = secrets.token_urlsafe(32)
            role = record.get("role", "user")
            tokens[token] = {"username": username, "role": role, "created_at": int(time.time())}
            save_json("token_store.json", tokens)
            return {"status": "success", "token": token, "username": username, "role": role}

        if action == "verify_token":
            token = data.get("token")
            record = tokens.get(token) if isinstance(token, str) else None
            if not isinstance(record, dict):
                return {"status": "error", "message": "Session is invalid or expired."}
            # Eight-hour maximum session lifetime.
            if int(time.time()) - int(record.get("created_at", 0)) > 28_800:
                tokens.pop(token, None)
                save_json("token_store.json", tokens)
                return {"status": "error", "message": "Session is invalid or expired."}
            return {"status": "success", "username": record.get("username"), "role": record.get("role", "user")}

        if action == "logout":
            token = data.get("token")
            if isinstance(token, str) and token in tokens:
                tokens.pop(token, None)
                save_json("token_store.json", tokens)
            return {"status": "success", "message": "Logged out."}

    return {"status": "error", "message": "Unsupported action."}


def handle_client(conn: socket.socket, addr: tuple[str, int]) -> None:
    try:
        with conn:
            conn.settimeout(10)
            header = _recv_exact(conn, 4)
            message_size = struct.unpack("!I", header)[0]
            if message_size <= 0 or message_size > MAX_MESSAGE_SIZE:
                raise ValueError("Invalid request size")
            encrypted_data = _recv_exact(conn, message_size)
            data = json.loads(decrypt_data(encrypted_data))
            if not isinstance(data, dict):
                raise ValueError("Invalid request format")
            response = handle_action(data)
            encrypted_response = encrypt_data(json.dumps(response, separators=(",", ":")))
            conn.sendall(struct.pack("!I", len(encrypted_response)) + encrypted_response)
    except Exception as exc:
        # Do not log credentials or decrypted request contents.
        print(f"Request from {addr[0]} failed: {type(exc).__name__}: {exc}")


def run_server() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((HOST, PORT))
        server_socket.listen()
        print(f"Authentication server listening on {HOST}:{PORT}")
        while True:
            conn, addr = server_socket.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    run_server()
