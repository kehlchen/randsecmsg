# randsecmsg

**randsecmsg** turns messages into authenticated, Base64-encoded ciphertext using PBKDF2-HMAC-SHA256 and AES-256-GCM. The project provides a browser app, a Python CLI, and a Tkinter desktop GUI.

## Security and compatibility

All three tools use the same binary format:

| Offset | Length | Value |
|---|---:|---|
| 0 | 16 bytes | Random salt |
| 16 | 12 bytes | Random AES-GCM nonce |
| 28 | Remaining | Ciphertext followed by the 16-byte GCM tag |

The encryption key is derived with PBKDF2-HMAC-SHA256 (390,000 iterations, 32-byte output). Each encryption uses a fresh cryptographically secure salt and nonce. The browser uses the Web Crypto API and produces the same format as Python's `AESGCM`, so tokens can be exchanged between all clients.

**Important:** A wrong password and a modified token both fail authentication. There is no password recovery. Use a long, unique password and share it through a separate trusted channel. Do not pass passwords through CLI arguments on shared systems because process listings may expose them.

## Python CLI

Requires Python 3.10+.

```bash
python -m pip install .
randsecmsg encrypt "Meet me at 8" 
randsecmsg decrypt "BASE64_TOKEN"
```

The CLI prompts for the password without echoing it. It also supports files and standard input/output:

```bash
randsecmsg encrypt --input-file message.txt --output-file message.rsm
randsecmsg decrypt --input-file message.rsm --output-file recovered.txt
cat message.txt | randsecmsg encrypt
```

For automation, `--password-file` reads a password from a file. Avoid `--password` unless you understand that command-line arguments can be visible to other local users.

## Desktop GUI

Install the package, then run:

```bash
python -m randsecmsg.gui
```

Tkinter is included with many Python distributions. On some Linux distributions it must be installed separately (for example, the `python3-tk` package).

## Browser app

After the changes are merged into `main`, GitHub Actions automatically deploys the `website/` directory to GitHub Pages at **https://kehlchen.github.io/randsecmsg/**. The deployment workflow can also be started manually from the Actions tab. In the repository settings, set **Settings → Pages → Build and deployment → Source** to **GitHub Actions**. Web Crypto requires a secure context (HTTPS or localhost). No backend is required; encryption and decryption happen in the browser.

For example:

```bash
cd website
python -m http.server 8000
```

Then visit `http://localhost:8000`.

## Development

```bash
python -m pip install -e ".[dev]"
pytest
```

## Limitations

- This tool encrypts text, not files or attachments.
- Base64 is an encoding, not encryption; confidentiality comes from AES-GCM.
- Browser security depends on serving the page from a trusted HTTPS origin. For sensitive use, inspect and host the static files yourself.
- The GUI and CLI run locally. The web app does not send plaintext, tokens, or passwords to a server.

## License

MIT. See [LICENSE](LICENSE).
