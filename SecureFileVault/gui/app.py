from __future__ import annotations

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path

from core.encryption import encrypt_file, decrypt_file
from core.integrity import sha256_file, compare_files
from algorithms import vigenere, hill, playfair


class SecureFileVaultApp:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("Secure File Vault")
        self.root.geometry("900x680")
        self.root.minsize(760, 580)
        self.root.configure(bg="#101827")

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook", background="#101827", borderwidth=0)
        style.configure("TNotebook.Tab", padding=(18, 10), background="#263449",
                        foreground="#e8eef7", font=("Segoe UI", 10, "bold"))
        style.map("TNotebook.Tab", background=[("selected", "#2563eb")])
        style.configure("TFrame", background="#101827")
        style.configure("TLabel", background="#101827", foreground="#e8eef7",
                        font=("Segoe UI", 10))
        style.configure("Title.TLabel", font=("Segoe UI", 22, "bold"), foreground="#ffffff")
        style.configure("Sub.TLabel", foreground="#9fb0c5")
        style.configure("TButton", padding=9, font=("Segoe UI", 10, "bold"))
        style.configure("Accent.TButton", background="#2563eb", foreground="white")
        style.map("Accent.TButton", background=[("active", "#1d4ed8")])
        style.configure("TEntry", padding=7)
        style.configure("TCombobox", padding=6)

        self._build()

    def run(self):
        self.root.mainloop()

    def _build(self):
        header = ttk.Frame(self.root, padding=(24, 20, 24, 12))
        header.pack(fill="x")
        ttk.Label(header, text="SECURE FILE VAULT", style="Title.TLabel").pack(anchor="w")
        ttk.Label(header, text="Protect files with authenticated encryption",
                  style="Sub.TLabel").pack(anchor="w", pady=(4, 0))

        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=20, pady=(8, 20))
        self._build_encrypt_tab(notebook)
        self._build_decrypt_tab(notebook)
        self._build_integrity_tab(notebook)
        self._build_cipher_tab(notebook)

    def _page(self, notebook, title):
        frame = ttk.Frame(notebook, padding=22)
        notebook.add(frame, text=title)
        return frame

    def _file_row(self, parent, label, variable, command):
        ttk.Label(parent, text=label).pack(anchor="w", pady=(12, 5))
        row = ttk.Frame(parent)
        row.pack(fill="x")
        ttk.Entry(row, textvariable=variable).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Browse", command=command).pack(side="left", padx=(8, 0))

    def _password_row(self, parent, label, variable):
        ttk.Label(parent, text=label).pack(anchor="w", pady=(14, 5))
        ttk.Entry(parent, textvariable=variable, show="•").pack(fill="x")

    def _build_encrypt_tab(self, notebook):
        page = self._page(notebook, "Encrypt File")
        ttk.Label(page, text="Encrypt a file", style="Title.TLabel").pack(anchor="w")
        ttk.Label(page, text="The original file is kept unchanged. Output uses the .svault format.",
                  style="Sub.TLabel").pack(anchor="w", pady=(5, 8))
        self.enc_source = tk.StringVar()
        self.enc_output = tk.StringVar()
        self.enc_password = tk.StringVar()
        self._file_row(page, "Choose original file", self.enc_source,
                       lambda: self.enc_source.set(filedialog.askopenfilename()))
        self._file_row(page, "Save encrypted file as", self.enc_output,
                       self._choose_enc_output)
        self._password_row(page, "Password (minimum 8 characters)", self.enc_password)
        ttk.Button(page, text="ENCRYPT FILE", style="Accent.TButton",
                   command=self._encrypt).pack(anchor="w", pady=22)
        ttk.Label(page, text="Security: AES-256-GCM + PBKDF2-HMAC-SHA256",
                  style="Sub.TLabel").pack(anchor="w")

    def _choose_enc_output(self):
        source = self.enc_source.get()
        initial = Path(source).name + ".svault" if source else "encrypted.svault"
        chosen = filedialog.asksaveasfilename(defaultextension=".svault",
                    initialfile=initial, filetypes=[("Vault files", "*.svault")])
        if chosen:
            self.enc_output.set(chosen)

    def _encrypt(self):
        try:
            if len(self.enc_password.get()) < 8:
                raise ValueError("Use a password of at least 8 characters.")
            if not self.enc_source.get() or not self.enc_output.get():
                raise ValueError("Choose both the source file and output location.")
            result = encrypt_file(self.enc_source.get(), self.enc_output.get(), self.enc_password.get())
            messagebox.showinfo("Encryption complete", f"Encrypted file saved to:\n{result}")
        except Exception as exc:
            messagebox.showerror("Encryption failed", str(exc))

    def _build_decrypt_tab(self, notebook):
        page = self._page(notebook, "Decrypt File")
        ttk.Label(page, text="Restore an encrypted file", style="Title.TLabel").pack(anchor="w")
        ttk.Label(page, text="Choose a .svault file and the folder for the restored file.",
                  style="Sub.TLabel").pack(anchor="w", pady=(5, 8))
        self.dec_source = tk.StringVar()
        self.dec_folder = tk.StringVar()
        self.dec_password = tk.StringVar()
        self._file_row(page, "Encrypted .svault file", self.dec_source,
                       lambda: self.dec_source.set(filedialog.askopenfilename(
                           filetypes=[("Vault files", "*.svault"), ("All files", "*.*")])))
        self._file_row(page, "Destination folder", self.dec_folder,
                       lambda: self.dec_folder.set(filedialog.askdirectory()))
        self._password_row(page, "Password", self.dec_password)
        ttk.Button(page, text="DECRYPT FILE", style="Accent.TButton",
                   command=self._decrypt).pack(anchor="w", pady=22)
        ttk.Label(page, text="Wrong password and modified files are rejected.",
                  style="Sub.TLabel").pack(anchor="w")

    def _decrypt(self):
        try:
            if not self.dec_source.get() or not self.dec_folder.get():
                raise ValueError("Choose the encrypted file and destination folder.")
            result = decrypt_file(self.dec_source.get(), self.dec_folder.get(), self.dec_password.get())
            messagebox.showinfo("Decryption complete", f"Restored file saved to:\n{result}")
        except Exception as exc:
            messagebox.showerror("Decryption failed", str(exc))

    def _build_integrity_tab(self, notebook):
        page = self._page(notebook, "Integrity Check")
        ttk.Label(page, text="SHA-256 verification", style="Title.TLabel").pack(anchor="w")
        ttk.Label(page, text="Generate a file fingerprint or compare two files.",
                  style="Sub.TLabel").pack(anchor="w", pady=(5, 8))
        self.hash_file = tk.StringVar()
        self.hash_result = tk.StringVar()
        self.compare_a = tk.StringVar()
        self.compare_b = tk.StringVar()
        self._file_row(page, "File to hash", self.hash_file,
                       lambda: self.hash_file.set(filedialog.askopenfilename()))
        ttk.Button(page, text="CALCULATE SHA-256", command=self._hash).pack(anchor="w", pady=10)
        ttk.Entry(page, textvariable=self.hash_result, state="readonly").pack(fill="x", pady=(0, 15))
        ttk.Separator(page).pack(fill="x", pady=8)
        self._file_row(page, "First file", self.compare_a,
                       lambda: self.compare_a.set(filedialog.askopenfilename()))
        self._file_row(page, "Second file", self.compare_b,
                       lambda: self.compare_b.set(filedialog.askopenfilename()))
        ttk.Button(page, text="COMPARE FILES", style="Accent.TButton",
                   command=self._compare).pack(anchor="w", pady=18)

    def _hash(self):
        try:
            if not self.hash_file.get():
                raise ValueError("Choose a file first.")
            self.hash_result.set(sha256_file(self.hash_file.get()))
        except Exception as exc:
            messagebox.showerror("Hash error", str(exc))

    def _compare(self):
        try:
            if not self.compare_a.get() or not self.compare_b.get():
                raise ValueError("Choose both files.")
            same = compare_files(self.compare_a.get(), self.compare_b.get())
            if same:
                messagebox.showinfo("Comparison", "MATCH: both files have the same SHA-256 hash.")
            else:
                messagebox.showwarning("Comparison", "MISMATCH: the files are different.")
        except Exception as exc:
            messagebox.showerror("Comparison error", str(exc))

    def _build_cipher_tab(self, notebook):
        page = self._page(notebook, "Classical Cipher Lab")
        ttk.Label(page, text="Classical cipher laboratory", style="Title.TLabel").pack(anchor="w")
        ttk.Label(page, text="Educational demonstrations only — not for protecting real files.",
                  style="Sub.TLabel").pack(anchor="w", pady=(5, 12))

        controls = ttk.Frame(page)
        controls.pack(fill="x")
        ttk.Label(controls, text="Algorithm").grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.cipher_name = tk.StringVar(value="Vigenere")
        ttk.Combobox(controls, textvariable=self.cipher_name, state="readonly",
                     values=["Vigenere", "Playfair", "Hill"], width=18).grid(row=0, column=1, sticky="w")
        ttk.Label(controls, text="Mode").grid(row=0, column=2, sticky="w", padx=(20, 8))
        self.cipher_mode = tk.StringVar(value="Encrypt")
        ttk.Combobox(controls, textvariable=self.cipher_mode, state="readonly",
                     values=["Encrypt", "Decrypt"], width=14).grid(row=0, column=3, sticky="w")

        ttk.Label(page, text="Input text").pack(anchor="w", pady=(16, 5))
        self.cipher_input = tk.Text(page, height=6, wrap="word", font=("Consolas", 11))
        self.cipher_input.pack(fill="x")
        self.cipher_key = tk.StringVar()
        ttk.Label(page, text="Key").pack(anchor="w", pady=(12, 5))
        ttk.Entry(page, textvariable=self.cipher_key).pack(fill="x")
        ttk.Button(page, text="RUN CIPHER", style="Accent.TButton",
                   command=self._run_cipher).pack(anchor="w", pady=14)
        ttk.Label(page, text="Output").pack(anchor="w", pady=(2, 5))
        self.cipher_output = tk.Text(page, height=6, wrap="word", font=("Consolas", 11))
        self.cipher_output.pack(fill="both", expand=True)

    def _run_cipher(self):
        try:
            text = self.cipher_input.get("1.0", "end-1c")
            key = self.cipher_key.get()
            algorithm = self.cipher_name.get().lower()
            mode = self.cipher_mode.get()
            module = {"vigenere": vigenere, "playfair": playfair, "hill": hill}[algorithm]
            result = module.encrypt(text, key) if mode == "Encrypt" else module.decrypt(text, key)
            self.cipher_output.delete("1.0", "end")
            self.cipher_output.insert("1.0", result)
        except Exception as exc:
            messagebox.showerror("Cipher error", str(exc))
