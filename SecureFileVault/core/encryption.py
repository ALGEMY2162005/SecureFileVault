"""Authenticated file encryption using AES-256-GCM."""
from __future__ import annotations

import os
import struct
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .key_derivation import derive_key

MAGIC = b"SVLT\x01\r\n\x00"  # 8-byte signature + format version
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
HEADER_FIXED_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE + 2


class VaultFormatError(ValueError):
    """The selected file is not a supported Secure File Vault file."""


def encrypt_file(source_path: str | Path, output_path: str | Path, password: str) -> Path:
    source = Path(source_path)
    output = Path(output_path)
    if not source.is_file():
        raise FileNotFoundError(f"Source file does not exist: {source}")
    if not password:
        raise ValueError("Password cannot be empty.")

    plaintext = source.read_bytes()
    filename = source.name.encode("utf-8")
    if len(filename) > 65535:
        raise ValueError("Filename is too long.")

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt, KEY_SIZE)

    # The original filename is authenticated as associated data, not encrypted.
    aad = MAGIC + salt + nonce + struct.pack(">H", len(filename)) + filename
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(aad + ciphertext)
    return output


def decrypt_file(encrypted_path: str | Path, output_dir: str | Path, password: str) -> Path:
    encrypted = Path(encrypted_path)
    if not encrypted.is_file():
        raise FileNotFoundError(f"Encrypted file does not exist: {encrypted}")
    if not password:
        raise ValueError("Password cannot be empty.")

    blob = encrypted.read_bytes()
    if len(blob) < HEADER_FIXED_SIZE + 16:
        raise VaultFormatError("File is too short to be a valid vault file.")
    if blob[:len(MAGIC)] != MAGIC:
        raise VaultFormatError("This file is not a supported .svault file.")

    offset = len(MAGIC)
    salt = blob[offset:offset + SALT_SIZE]
    offset += SALT_SIZE
    nonce = blob[offset:offset + NONCE_SIZE]
    offset += NONCE_SIZE
    name_len = struct.unpack(">H", blob[offset:offset + 2])[0]
    offset += 2
    if name_len == 0 or offset + name_len + 16 > len(blob):
        raise VaultFormatError("Invalid vault file header.")

    filename_bytes = blob[offset:offset + name_len]
    offset += name_len
    try:
        # basename prevents a crafted vault header from writing outside output_dir.
        filename = Path(filename_bytes.decode("utf-8")).name
    except UnicodeDecodeError as exc:
        raise VaultFormatError("Invalid filename stored in vault file.") from exc
    if not filename or filename in {".", ".."}:
        filename = "restored_file"

    aad = blob[:offset]
    ciphertext = blob[offset:]
    key = derive_key(password, salt, KEY_SIZE)

    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except Exception as exc:
        # Do not distinguish a wrong password from tampering.
        raise ValueError("Decryption failed: wrong password or the vault file was modified.") from exc

    destination_dir = Path(output_dir)
    destination_dir.mkdir(parents=True, exist_ok=True)
    output = destination_dir / filename
    if output.exists():
        stem, suffix = output.stem, output.suffix
        counter = 1
        while (destination_dir / f"{stem}_restored_{counter}{suffix}").exists():
            counter += 1
        output = destination_dir / f"{stem}_restored_{counter}{suffix}"

    output.write_bytes(plaintext)
    return output
