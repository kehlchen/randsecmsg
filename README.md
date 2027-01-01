# randsecmsg

**randsecmsg** is an encrypted-message project with a browser utility, Python CLI, and Tkinter desktop GUI. The existing password-based format uses PBKDF2-HMAC-SHA256 and AES-256-GCM.

## Experimental E2E messenger protocol

The experimental Python core in `randsecmsg.messenger_crypto` adds:

- RSA-3072+ identities and RSA-OAEP-SHA256 key wrapping.
- A fresh AES-256-GCM key and nonce for every message.
- A reversible Unicode symbol transport. The symbols are encoding, not the encryption itself.
- Canonical username profile URLs and a browser QR-code generator.

Example:

```python
from randsecmsg.messenger_crypto import (
    generate_key_pair,
    encrypt_for_recipient,
    decrypt_for_recipient,
    username_profile_url,
)

alice_private, alice_public = generate_key_pair()
ciphertext = encrypt_for_recipient("Hello Alice", alice_public)
assert decrypt_for_recipient(ciphertext, alice_private) == "Hello Alice"
print(ciphertext)
print(username_profile_url("@alice"))
```

See [the protocol and architecture notes](docs/MESSENGER_PROTOCOL.md) for the envelope, key-handling requirements, QR identity semantics, and remaining network components.

**Important:** this is not yet a complete network messenger. The QR code selects an `@username` profile; it does not resolve a public key or deliver messages. A production deployment still needs an authenticated username directory, a ciphertext-only relay, key verification, encrypted key storage/backups, and multi-device/key-rotation handling. Never treat a username QR link as proof of identity.

## Existing password-based tools

### Python CLI

Requires Python 3.10+.

```bash
python -m pip install .
randsecmsg encrypt "Meet me at 8"
randsecmsg decrypt "BASE64_TOKEN"
```

### Desktop GUI

```bash
python -m randsecmsg.gui
```

### Browser app

The static website is deployed to GitHub Pages:

https://kehlchen.github.io/randsecmsg/

It includes the username QR link generator and the existing password-based encryption utility. Web Crypto requires HTTPS or localhost.

## Development

```bash
python -m pip install -e ".[dev]"
pytest
```

## Security notes

- The legacy password format and experimental RSA hybrid format are separate protocols; do not mix their tokens.
- AES-GCM authentication rejects modified messages.
- Losing the recipient private key makes messages encrypted to that key unrecoverable.
- Verify contact public-key fingerprints through an independent channel before trusting them.
- Do not upload private keys or plaintext to a relay.

## License

MIT. See [LICENSE](LICENSE).
