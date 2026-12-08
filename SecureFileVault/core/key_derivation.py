"""Password-based key derivation."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITERATIONS = 600_000


def derive_key(password: str, salt: bytes, length: int = 32) -> bytes:
    if not isinstance(password, str) or not password:
        raise ValueError("A non-empty password is required.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        iterations=ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))
