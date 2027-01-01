from __future__ import annotations

import pytest

from randsecmsg.messenger_crypto import (
    UnicodeMessageDecryptionError,
    UnicodeMessageFormatError,
    decrypt_for_recipient,
    encrypt_for_recipient,
    generate_key_pair,
    username_profile_url,
)


@pytest.fixture()
def identity() -> tuple[bytes, bytes]:
    return generate_key_pair()


def test_rsa_hybrid_unicode_round_trip(identity: tuple[bytes, bytes]) -> None:
    private_key, public_key = identity
    plaintext = "Hallo 👋 Hallo — geheime Nachricht"
    token = encrypt_for_recipient(plaintext, public_key)
    assert set(token).issubset(set("¤§¶÷¿±¬°×•∆∇≈≠≤≥"))
    assert decrypt_for_recipient(token, private_key) == plaintext


def test_same_message_encrypts_differently(identity: tuple[bytes, bytes]) -> None:
    _, public_key = identity
    first = encrypt_for_recipient("A A", public_key)
    second = encrypt_for_recipient("A A", public_key)
    assert first != second


def test_only_recipient_can_decrypt(identity: tuple[bytes, bytes]) -> None:
    _, public_key = identity
    other_private, _ = generate_key_pair()
    token = encrypt_for_recipient("private", public_key)
    with pytest.raises(UnicodeMessageDecryptionError):
        decrypt_for_recipient(token, other_private)


def test_tampering_is_rejected(identity: tuple[bytes, bytes]) -> None:
    private_key, public_key = identity
    token = encrypt_for_recipient("private", public_key)
    replacement = "¤" if token[0] != "¤" else "§"
    modified = replacement + token[1:]
    with pytest.raises((UnicodeMessageFormatError, UnicodeMessageDecryptionError)):
        decrypt_for_recipient(modified, private_key)


@pytest.mark.parametrize("token", ["", "abc", "not-a-randsecmsg"])
def test_malformed_unicode_is_rejected(identity: tuple[bytes, bytes], token: str) -> None:
    private_key, _ = identity
    with pytest.raises(UnicodeMessageFormatError):
        decrypt_for_recipient(token, private_key)


def test_username_qr_destination() -> None:
    assert username_profile_url("@Robin") == "https://kehlchen.github.io/randsecmsg/?user=@robin"


def test_invalid_username_is_rejected() -> None:
    with pytest.raises(ValueError):
        username_profile_url("@ab")
