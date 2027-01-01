"""Secure message encryption utilities."""

from .crypto import decrypt_msg, encrypt_msg
from .messenger_crypto import (
    decrypt_for_recipient,
    encrypt_for_recipient,
    generate_key_pair,
    username_profile_url,
)

__all__ = [
    "decrypt_msg",
    "encrypt_msg",
    "decrypt_for_recipient",
    "encrypt_for_recipient",
    "generate_key_pair",
    "username_profile_url",
]
__version__ = "1.1.0"
