"""Socket client used by the Flask web application."""

from __future__ import annotations

import json
import os
import socket
import struct
from typing import Any

from utils import decrypt_data, encrypt_data

HOST = os.environ.get("AUTH_SERVER_HOST", "127.0.0.1")
PORT = int(os.environ.get("AUTH_SERVER_PORT", "65432"))
MAX_MESSAGE_SIZE = 1_048_576


def _receive_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise ConnectionError("Authentication server closed the connection unexpectedly")
        chunks.extend(chunk)
    return bytes(chunks)


def send_request(payload: dict[str, Any]) -> dict[str, Any]:
    """Send one encrypted, length-prefixed JSON request and return its response."""
    encrypted = encrypt_data(json.dumps(payload, separators=(",", ":")))
    if len(encrypted) > MAX_MESSAGE_SIZE:
        raise ValueError("Request is too large")

    with socket.create_connection((HOST, PORT), timeout=5) as sock:
        sock.settimeout(5)
        sock.sendall(struct.pack("!I", len(encrypted)) + encrypted)
        response_size = struct.unpack("!I", _receive_exact(sock, 4))[0]
        if response_size > MAX_MESSAGE_SIZE:
            raise ValueError("Server response is too large")
        encrypted_response = _receive_exact(sock, response_size)

    response = json.loads(decrypt_data(encrypted_response))
    if not isinstance(response, dict):
        raise ValueError("Invalid response from authentication server")
    return response


def send_credentials(username: str, password: str, action: str, token: str | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {"action": action, "username": username, "password": password}
    if token:
        payload["token"] = token
    try:
        return send_request(payload)
    except (OSError, TimeoutError, ConnectionError, ValueError) as exc:
        return {"status": "error", "message": f"Authentication service unavailable: {exc}"}
