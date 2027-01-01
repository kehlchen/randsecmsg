import base64

import pytest

from randsecmsg.crypto import DecryptionError, MessageFormatError, decrypt_msg, encrypt_msg


def test_round_trip_unicode() -> None:
    plaintext = "Geheimer Plan für den Server-Umzug 🔐"
    token = encrypt_msg(plaintext, "correct horse battery staple")
    assert decrypt_msg(token, "correct horse battery staple") == plaintext


def test_each_encryption_uses_fresh_randomness() -> None:
    first = encrypt_msg("same message", "password")
    second = encrypt_msg("same message", "password")
    assert first != second


def test_wrong_password_fails_authentication() -> None:
    token = encrypt_msg("secret", "right")
    with pytest.raises(DecryptionError):
        decrypt_msg(token, "wrong")


def test_tampering_fails_authentication() -> None:
    raw = bytearray(base64.b64decode(encrypt_msg("secret", "password")))
    raw[-1] ^= 1
    token = base64.b64encode(raw).decode("ascii")
    with pytest.raises(DecryptionError):
        decrypt_msg(token, "password")


@pytest.mark.parametrize("token", ["", "not base64!", "YWJj"])
def test_malformed_tokens_are_rejected(token: str) -> None:
    with pytest.raises(MessageFormatError):
        decrypt_msg(token, "password")


def test_empty_plaintext_is_supported() -> None:
    token = encrypt_msg("", "password")
    assert decrypt_msg(token, "password") == ""


def test_empty_password_is_rejected() -> None:
    with pytest.raises(ValueError, match="Password must not be empty"):
        encrypt_msg("message", "")
