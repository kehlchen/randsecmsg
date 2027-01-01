"""Shared encryption format used by the CLI and desktop application.

Token layout: 16-byte salt || 12-byte nonce || AES-GCM ciphertext and 16-byte tag,
encoded as standard Base64. The browser implementation uses the same layout.
"""

from __future__ import annotations

import base64
import binascii
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_LENGTH = 16
NONCE_LENGTH = 12
KEY_LENGTH = 32
TAG_LENGTH = 16
PBKDF2_ITERATIONS = 390_000


class MessageFormatError(ValueError):
    """Raised when an encoded message is malformed."""


class DecryptionError(ValueError):
    """Raised when a password is wrong or authentication fails."""


def _derive_key(secret: str, salt: bytes) -> bytes:
    if not secret:
        raise ValueError("Password must not be empty.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(secret.encode("utf-8"))


def encrypt_msg(plaintext: str, secret: str) -> str:
    """Encrypt text and return a portable Base64 token."""
    if not isinstance(plaintext, str):
        raise TypeError("Plaintext must be a string.")
    salt = os.urandom(SALT_LENGTH)
    nonce = os.urandom(NONCE_LENGTH)
    key = _derive_key(secret, salt)
    ciphertext_and_tag = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.b64encode(salt + nonce + ciphertext_and_tag).decode("ascii")


def decrypt_msg(token: str, secret: str) -> str:
    """Decrypt a token, rejecting malformed data and authentication failures."""
    try:
        raw = base64.b64decode(token.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise MessageFormatError("Message is not valid Base64.") from exc

    minimum_length = SALT_LENGTH + NONCE_LENGTH + TAG_LENGTH
    if len(raw) < minimum_length:
        raise MessageFormatError("Message is too short or truncated.")

    salt = raw[:SALT_LENGTH]
    nonce = raw[SALT_LENGTH : SALT_LENGTH + NONCE_LENGTH]
    ciphertext_and_tag = raw[SALT_LENGTH + NONCE_LENGTH :]
    key = _derive_key(secret, salt)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext_and_tag, None)
    except InvalidTag as exc:
        raise DecryptionError("Decryption failed: wrong password or modified message.") from exc
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DecryptionError("Decrypted data is not valid UTF-8.") from exc
