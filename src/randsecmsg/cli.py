"""Command-line interface for randsecmsg."""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from .crypto import DecryptionError, MessageFormatError, decrypt_msg, encrypt_msg


def _read_input(value: str | None, input_file: str | None) -> str:
    if input_file:
        return Path(input_file).read_text(encoding="utf-8")
    if value is not None:
        return value
    if not sys.stdin.isatty():
        return sys.stdin.read()
    raise ValueError("Provide a message argument, --input-file, or pipe text through stdin.")


def _write_output(value: str, output_file: str | None) -> None:
    if output_file:
        Path(output_file).write_text(value, encoding="utf-8")
    else:
        print(value)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="randsecmsg",
        description="Encrypt and decrypt messages with AES-256-GCM.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    for command in ("encrypt", "decrypt"):
        sub = subparsers.add_parser(command)
        sub.add_argument("message", nargs="?", help="Plaintext or Base64 token.")
        sub.add_argument("-i", "--input-file", help="Read input from a UTF-8 file.")
        sub.add_argument("-o", "--output-file", help="Write output to a UTF-8 file.")
        sub.add_argument("-p", "--password", help="Password (less safe: visible in process listings).")
        sub.add_argument("--password-file", help="Read password from a file.")
    return parser


def _get_password(args: argparse.Namespace) -> str:
    if args.password is not None and args.password_file:
        raise ValueError("Use either --password or --password-file, not both.")
    if args.password_file:
        return Path(args.password_file).read_text(encoding="utf-8").rstrip("\r\n")
    if args.password is not None:
        return args.password
    return getpass.getpass("Password: ")


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        value = _read_input(args.message, args.input_file)
        password = _get_password(args)
        result = encrypt_msg(value, password) if args.command == "encrypt" else decrypt_msg(value.strip(), password)
        _write_output(result, args.output_file)
        return 0
    except (OSError, ValueError, MessageFormatError, DecryptionError) as exc:
        print(f"randsecmsg: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
