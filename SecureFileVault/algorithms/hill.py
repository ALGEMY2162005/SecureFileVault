import math
import re

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _mod_inverse(value: int, modulus: int = 26) -> int:
    value %= modulus
    for candidate in range(1, modulus):
        if (value * candidate) % modulus == 1:
            return candidate
    raise ValueError("Hill key matrix is not invertible modulo 26.")


def _key_matrix(key: str):
    letters = [ord(c.upper()) - 65 for c in key if c.isalpha()]
    if len(letters) != 4:
        raise ValueError("Hill key must contain exactly 4 letters (a 2x2 matrix).")
    a, b, c, d = letters
    determinant = (a * d - b * c) % 26
    if math.gcd(determinant, 26) != 1:
        raise ValueError("Invalid Hill key: determinant must be coprime with 26.")
    return [[a, b], [c, d]]


def _inverse_matrix(matrix):
    a, b = matrix[0]
    c, d = matrix[1]
    inv_det = _mod_inverse(a * d - b * c)
    return [[(d * inv_det) % 26, (-b * inv_det) % 26],
            [(-c * inv_det) % 26, (a * inv_det) % 26]]


def _process(text: str, matrix):
    letters = re.sub("[^A-Za-z]", "", text).upper()
    if len(letters) % 2:
        letters += "X"
    output = []
    for i in range(0, len(letters), 2):
        x, y = ord(letters[i]) - 65, ord(letters[i + 1]) - 65
        p = (matrix[0][0] * x + matrix[0][1] * y) % 26
        q = (matrix[1][0] * x + matrix[1][1] * y) % 26
        output.extend((chr(p + 65), chr(q + 65)))
    return "".join(output)


def encrypt(text: str, key: str) -> str:
    return _process(text, _key_matrix(key))


def decrypt(text: str, key: str) -> str:
    return _process(text, _inverse_matrix(_key_matrix(key)))
