def _shift_char(ch: str, shift: int) -> str:
    base = ord("A") if ch.isupper() else ord("a")
    return chr((ord(ch) - base + shift) % 26 + base)


def encrypt(text: str, key: str) -> str:
    key_letters = [c.upper() for c in key if c.isalpha()]
    if not key_letters:
        raise ValueError("Vigenere key must contain at least one letter.")
    result, j = [], 0
    for ch in text:
        if ch.isalpha():
            shift = ord(key_letters[j % len(key_letters)]) - ord("A")
            result.append(_shift_char(ch, shift))
            j += 1
        else:
            result.append(ch)
    return "".join(result)


def decrypt(text: str, key: str) -> str:
    key_letters = [c.upper() for c in key if c.isalpha()]
    if not key_letters:
        raise ValueError("Vigenere key must contain at least one letter.")
    result, j = [], 0
    for ch in text:
        if ch.isalpha():
            shift = ord(key_letters[j % len(key_letters)]) - ord("A")
            result.append(_shift_char(ch, -shift))
            j += 1
        else:
            result.append(ch)
    return "".join(result)
