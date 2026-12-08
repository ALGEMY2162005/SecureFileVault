import tempfile
import unittest
from pathlib import Path
from core.encryption import encrypt_file, decrypt_file


class VaultTests(unittest.TestCase):
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            original = base / "sample.txt"
            original.write_bytes(b"Secret data\x00with binary bytes")
            encrypted = base / "sample.svault"
            restored_dir = base / "restored"
            encrypt_file(original, encrypted, "StrongPass123!")
            restored = decrypt_file(encrypted, restored_dir, "StrongPass123!")
            self.assertEqual(original.read_bytes(), restored.read_bytes())

    def test_wrong_password_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            original = base / "sample.txt"
            original.write_text("Secret")
            encrypted = base / "sample.svault"
            encrypt_file(original, encrypted, "StrongPass123!")
            with self.assertRaises(ValueError):
                decrypt_file(encrypted, base / "out", "WrongPass123!")


if __name__ == "__main__":
    unittest.main()
