"""Hybrid public-key message encryption with a reversible Unicode transport.

Each message gets a fresh AES-256-GCM key and nonce. RSA-OAEP-SHA256 wraps
that AES key for the recipient. The Unicode alphabet is an encoding only;
confidentiality and integrity come from the cryptographic primitives.
"""
from __future__ import annotations

import os
import re
from urllib.parse import quote

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"RSM1"
NONCE_LENGTH = 12
AES_KEY_LENGTH = 32
TAG_LENGTH = 16
RSA_KEY_SIZE = 3072
# Two symbols encode one byte. All symbols are distinct, printable Unicode.
UNICODE_ALPHABET = "¤§¶÷¿±¬°×•∆∇≈≠≤≥"
USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_]{3,24}$")


class UnicodeMessageFormatError(ValueError):
    """Raised when a Unicode message is malformed or truncated."""


class UnicodeMessageDecryptionError(ValueError):
    """Raised when a message cannot be authenticated or decrypted."""


def generate_key_pair() -> tuple[bytes, bytes]:
    """Return (private_pem, public_pem) for a fresh 3072-bit RSA identity."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def _load_public_key(value: bytes | str):
    try:
        key = serialization.load_pem_public_key(value.encode() if isinstance(value, str) else value)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid PEM public key.") from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 3072:
        raise ValueError("An RSA public key of at least 3072 bits is required.")
    return key


def _load_private_key(value: bytes | str):
    try:
        key = serialization.load_pem_private_key(value.encode() if isinstance(value, str) else value, password=None)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid or password-protected PEM private key.") from exc
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 3072:
        raise ValueError("An RSA private key of at least 3072 bits is required.")
    return key


def _encode_unicode(raw: bytes) -> str:
    return "".join(UNICODE_ALPHABET[byte >> 4] + UNICODE_ALPHABET[byte & 15] for byte in raw)


def _decode_unicode(value: str) -> bytes:
    if len(value) % 2:
        raise UnicodeMessageFormatError("Unicode message has an incomplete byte.")
    reverse = {symbol: index for index, symbol in enumerate(UNICODE_ALPHABET)}
    try:
        return bytes((reverse[value[index]] << 4) | reverse[value[index + 1]] for index in range(0, len(value), 2))
    except KeyError as exc:
        raise UnicodeMessageFormatError("Unicode message contains an unsupported character.") from exc


def encrypt_for_recipient(plaintext: str, recipient_public_key: bytes | str) -> str:
    """Encrypt plaintext for one recipient and return its Unicode ciphertext."""
    if not isinstance(plaintext, str):
        raise TypeError("Plaintext must be a string.")
    public_key = _load_public_key(recipient_public_key)
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_LENGTH)
    wrapped_key = public_key.encrypt(
        aes_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=MAGIC),
    )
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext.encode("utf-8"), MAGIC)
    payload = MAGIC + len(wrapped_key).to_bytes(2, "big") + wrapped_key + nonce + ciphertext
    return _encode_unicode(payload)


def decrypt_for_recipient(unicode_message: str, recipient_private_key: bytes | str) -> str:
    """Authenticate and decrypt a Unicode ciphertext using the recipient key."""
    raw = _decode_unicode(unicode_message)
    minimum = len(MAGIC) + 2 + NONCE_LENGTH + TAG_LENGTH
    if len(raw) < minimum or raw[:4] != MAGIC:
        raise UnicodeMessageFormatError("Unsupported version or truncated Unicode message.")
    wrapped_length = int.from_bytes(raw[4:6], "big")
    nonce_start = 6 + wrapped_length
    ciphertext_start = nonce_start + NONCE_LENGTH
    if wrapped_length == 0 or len(raw) < ciphertext_start + TAG_LENGTH:
        raise UnicodeMessageFormatError("Unicode message is truncated.")
    private_key = _load_private_key(recipient_private_key)
    try:
        aes_key = private_key.decrypt(
            raw[6:nonce_start],
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=MAGIC),
        )
        if len(aes_key) != AES_KEY_LENGTH:
            raise UnicodeMessageDecryptionError("Wrapped message key has an invalid length.")
        plaintext = AESGCM(aes_key).decrypt(raw[nonce_start:ciphertext_start], raw[ciphertext_start:], MAGIC)
        return plaintext.decode("utf-8")
    except (ValueError, InvalidTag, UnicodeDecodeError) as exc:
        raise UnicodeMessageDecryptionError("Could not decrypt: wrong key or modified message.") from exc


def username_profile_url(username: str, base_url: str = "https://kehlchen.github.io/randsecmsg/") -> str:
    """Build the canonical QR destination for an @username profile."""
    if not USERNAME_PATTERN.fullmatch(username.lstrip("@")):
        raise ValueError("Username must contain 3–24 letters, numbers, or underscores.")
    normalized = username.lstrip("@").lower()
    return f"{base_url}?user={quote('@' + normalized, safe='@')}"
