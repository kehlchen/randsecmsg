# E2E messenger protocol (RSM1)

## Current implementation scope

The Python core in `randsecmsg.messenger_crypto` implements the cryptographic message envelope and the canonical username-profile URL. It is a protocol foundation, not yet a complete network messenger: there is no account directory, relay, delivery queue, presence service, or multi-device key management in this change.

## Cryptographic envelope

1. Generate a fresh 256-bit AES key for every message.
2. Encrypt UTF-8 plaintext with AES-256-GCM and a fresh 96-bit nonce.
3. Wrap the AES key with the recipient's RSA-3072+ public key using RSA-OAEP with SHA-256 and the `RSM1` label.
4. Authenticate the protocol magic as AES-GCM associated data.
5. Serialize `RSM1 || wrapped-key-length (2-byte big-endian) || wrapped-key || nonce || ciphertext-and-tag`.
6. Encode every byte as two symbols from the fixed 16-character Unicode alphabet.

The alphabet is transport encoding, not substitution encryption. Fresh AES keys and nonces ensure that repeated plaintexts (including repeated letters) do not produce deterministic ciphertext. The same plaintext encrypted twice for the same recipient should produce different output.

## Identity and QR links

Usernames are case-insensitive ASCII identifiers, 3–24 characters: letters, digits, and underscores. A profile QR code must encode the canonical URL:

`https://kehlchen.github.io/randsecmsg/?user=@username`

The URL selects a profile name only. It does **not** contain a public key and does not prove that the profile belongs to a particular person. A production messenger needs a username-to-public-key directory and an out-of-band fingerprint / QR verification flow to prevent account impersonation and key substitution.

## Key handling requirements

- Generate identity keys on the user's device.
- Never upload private keys or plaintext to a relay or directory.
- Encrypt private keys at rest with a user passphrase or platform keystore before persistence.
- Provide encrypted backup/export and recovery warnings.
- Verify contact key fingerprints before treating a contact as trusted.
- Rotate keys with an authenticated identity-change procedure; never silently replace a trusted key.

## Network architecture still required

A usable multi-user messenger needs an authenticated username registration/directory service, a store-and-forward relay that sees ciphertext only, abuse controls, delivery receipts, and a documented key-change policy. The relay must not be trusted to authenticate public keys by itself. This protocol implementation deliberately does not pretend that a QR username link alone delivers messages or establishes trust.
