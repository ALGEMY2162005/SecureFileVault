"""SHA-256 file fingerprint utilities."""
import hashlib
from pathlib import Path


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compare_files(first: str | Path, second: str | Path) -> bool:
    return sha256_file(first) == sha256_file(second)
