"""Signing service that holds the key apart from the recorder.

The recorder must not be able to read the signing key, or a compromised agent could forge the
record. These signers expose only `sign(message) -> signature`; the private key stays where the
signer runs. In production the socket signer runs as a separate OS user, with the socket
permissioned so the recorder's user may connect but cannot read the key file.

- LocalSigner: in-process key. Convenient, but no separation. Use only for tests or single-user dev.
- SocketSigner / serve_signer: the recorder connects over an AF_UNIX socket; the key lives in the
  server process.
"""

from __future__ import annotations

import os
import socket
import threading
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from blackbox.keys import key_id, load_private, load_public, public_raw

_DIGEST = 32  # we sign a fixed-size message (the checkpoint message is 22+8+32 bytes, see note)
# The checkpoint message is longer than 32 bytes, so the socket protocol frames the message with a
# 2-byte big-endian length prefix, then returns the 64-byte signature.


class LocalSigner:
    def __init__(self, private_key: Ed25519PrivateKey):
        self._key = private_key
        self.public_key = private_key.public_key()
        self.key_id = key_id(self.public_key)

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)


class SocketSigner:
    """Client: asks the signer process to sign, over an AF_UNIX socket."""

    def __init__(self, socket_path: str | os.PathLike, public_key: Ed25519PublicKey):
        self.socket_path = str(socket_path)
        self.public_key = public_key
        self.key_id = key_id(public_key)

    @classmethod
    def from_pubfile(cls, socket_path, pub_path) -> "SocketSigner":
        return cls(socket_path, load_public(pub_path))

    def sign(self, message: bytes) -> bytes:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(self.socket_path)
            sock.sendall(len(message).to_bytes(2, "big") + message)
            sig = _recv_exact(sock, 64)
        self.public_key.verify(sig, message)  # fail fast if the signer is wrong
        return sig


def serve_signer(socket_path: str | os.PathLike, private_key: Ed25519PrivateKey, ready: threading.Event | None = None):
    """Blocking signer server over AF_UNIX. Run as a separate user in production."""
    path = str(socket_path)
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(path)
        try:
            os.chmod(path, 0o660)  # group may connect; key file stays 0600 and unreadable
        except OSError:
            pass
        server.listen(8)
        if ready is not None:
            ready.set()
        while True:
            conn, _ = server.accept()
            with conn:
                try:
                    length = int.from_bytes(_recv_exact(conn, 2), "big")
                    message = _recv_exact(conn, length)
                    conn.sendall(private_key.sign(message))
                except (ConnectionError, OSError):
                    continue


def serve_signer_in_thread(socket_path, private_key) -> threading.Thread:
    ready = threading.Event()
    thread = threading.Thread(target=serve_signer, args=(socket_path, private_key, ready), daemon=True)
    thread.start()
    ready.wait(5)
    return thread


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    got = 0
    while got < n:
        chunk = sock.recv(n - got)
        if not chunk:
            raise ConnectionError("signer connection closed early")
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks)


def unix_sockets_supported() -> bool:
    return hasattr(socket, "AF_UNIX")
