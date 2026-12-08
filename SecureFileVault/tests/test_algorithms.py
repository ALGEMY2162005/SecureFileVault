import unittest
from algorithms import vigenere, hill, playfair


class ClassicalCipherTests(unittest.TestCase):
    def test_vigenere_round_trip(self):
        text = "Attack at dawn!"
        self.assertEqual(vigenere.decrypt(vigenere.encrypt(text, "LEMON"), "LEMON"), text)

    def test_hill_round_trip(self):
        text = "HELP"
        encrypted = hill.encrypt(text, "HILL")
        self.assertEqual(hill.decrypt(encrypted, "HILL"), text)

    def test_playfair_known_example(self):
        encrypted = playfair.encrypt("HIDE THE GOLD IN THE TREE STUMP", "PLAYFAIR EXAMPLE")
        self.assertEqual(encrypted, "BMODZBXDNABEKUDMUIXMMOUVIF")


if __name__ == "__main__":
    unittest.main()
