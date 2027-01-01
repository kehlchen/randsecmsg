"""Tkinter desktop interface for randsecmsg."""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk

from .crypto import DecryptionError, MessageFormatError, decrypt_msg, encrypt_msg


class RandSecMsgApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        root.title("randsecmsg")
        root.geometry("720x560")
        root.minsize(520, 420)

        main = ttk.Frame(root, padding=18)
        main.pack(fill="both", expand=True)
        ttk.Label(main, text="randsecmsg", font=("TkDefaultFont", 20, "bold")).pack(anchor="w")
        ttk.Label(main, text="Private message encryption · AES-256-GCM").pack(anchor="w", pady=(0, 14))

        ttk.Label(main, text="Message or encrypted token").pack(anchor="w")
        self.message = tk.Text(main, height=11, wrap="word", undo=True)
        self.message.pack(fill="both", expand=True, pady=(4, 12))

        password_row = ttk.Frame(main)
        password_row.pack(fill="x", pady=(0, 12))
        ttk.Label(password_row, text="Password").pack(side="left")
        self.password = tk.StringVar()
        self.password_entry = ttk.Entry(password_row, textvariable=self.password, show="•")
        self.password_entry.pack(side="left", fill="x", expand=True, padx=10)
        self.show_password = tk.BooleanVar(value=False)
        ttk.Checkbutton(password_row, text="Show", variable=self.show_password, command=self._toggle_password).pack(side="right")

        actions = ttk.Frame(main)
        actions.pack(fill="x")
        ttk.Button(actions, text="Encrypt", command=self._encrypt).pack(side="left")
        ttk.Button(actions, text="Decrypt", command=self._decrypt).pack(side="left", padx=8)
        ttk.Button(actions, text="Copy result", command=self._copy).pack(side="right")
        ttk.Button(actions, text="Clear", command=self._clear).pack(side="right", padx=8)

        self.status = tk.StringVar(value="Everything is processed locally on this device.")
        ttk.Label(main, textvariable=self.status, wraplength=660).pack(anchor="w", pady=(12, 0))

    def _toggle_password(self) -> None:
        self.password_entry.configure(show="" if self.show_password.get() else "•")

    def _transform(self, encrypt: bool) -> None:
        password = self.password.get()
        if not password:
            messagebox.showwarning("Password required", "Enter a password first.")
            return
        value = self.message.get("1.0", "end-1c")
        try:
            result = encrypt_msg(value, password) if encrypt else decrypt_msg(value.strip(), password)
        except (ValueError, MessageFormatError, DecryptionError) as exc:
            messagebox.showerror("Could not process message", str(exc))
            self.status.set("Operation failed.")
            return
        self.message.delete("1.0", "end")
        self.message.insert("1.0", result)
        self.status.set("Encrypted successfully." if encrypt else "Decrypted successfully.")

    def _encrypt(self) -> None:
        self._transform(True)

    def _decrypt(self) -> None:
        self._transform(False)

    def _copy(self) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(self.message.get("1.0", "end-1c"))
        self.status.set("Copied to clipboard.")

    def _clear(self) -> None:
        self.message.delete("1.0", "end")
        self.password.set("")
        self.status.set("Cleared.")


def main() -> None:
    root = tk.Tk()
    RandSecMsgApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
