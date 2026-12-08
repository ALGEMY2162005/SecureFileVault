# Secure File Vault

A Python desktop application for protecting files with authenticated encryption.

## Features

- AES-256-GCM file encryption and authenticated decryption.
- PBKDF2-HMAC-SHA256 password-based key derivation (600,000 iterations).
- Random 16-byte salt and 12-byte nonce for every encryption.
- SHA-256 file fingerprint and file comparison.
- Educational Vigenere, Playfair, and 2x2 Hill cipher laboratory.
- Tkinter desktop interface.
- Original source files are never overwritten.

## Requirements

- Python 3.10 or newer
- pip
- Tkinter (usually included with standard Python on Windows)

## Setup on Windows

Open PowerShell in the project folder:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python main.py
```

If PowerShell blocks activation, run the application using:

```powershell
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe main.py
```

## Run tests

```powershell
python -m unittest discover -s tests -v
```

## How the vault format works

The binary `.svault` file stores:

1. 8-byte magic/version marker
2. 16-byte random salt
3. 12-byte random AES-GCM nonce
4. 2-byte filename length
5. Original filename (UTF-8)
6. AES-GCM ciphertext followed by its authentication tag

PBKDF2-HMAC-SHA256 derives a 32-byte key from the password and salt. The header, including the filename, is authenticated as associated data. The filename is not encrypted, but changing it causes authentication to fail. AES-GCM detects a wrong password and modifications to the encrypted file.

## Security notes

- Use a long, unique password and do not lose it. There is no password recovery.
- A new random salt and nonce are generated for each encryption.
- Never reuse an AES-GCM nonce with the same key.
- The educational classical ciphers are weak and must not be used to protect real information.
- The current implementation reads the selected file into memory. For very large files, a streaming authenticated-encryption design should be implemented.
- SHA-256 fingerprints are useful for comparison, but a hash alone does not authenticate who created a file.
- The app does not store user passwords.

## Team work split suggestion

- Member 1: core/encryption.py, core/key_derivation.py,
  core/integrity.py, and security testing.

- Member 2: gui/, algorithms/, application integration,
  algorithm testing, and documentation.

All team members should review and understand the complete project.