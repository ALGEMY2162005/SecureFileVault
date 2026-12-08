import string


def _matrix(key: str):
    chars = []
    for ch in (key + string.ascii_uppercase):
        ch = ch.upper()
        if ch == "J":
            ch = "I"
        if ch in string.ascii_uppercase and ch not in chars:
            chars.append(ch)
    return [chars[i:i + 5] for i in range(0, 25, 5)]


def _prepare(text: str) -> str:
    cleaned = "".join(c.upper() for c in text if c.isalpha()).replace("J", "I")
    pairs, i = [], 0
    while i < len(cleaned):
        a = cleaned[i]
        if i + 1 >= len(cleaned):
            b = "X" if a != "X" else "Q"
            i += 1
        elif cleaned[i + 1] == a:
            b = "X" if a != "X" else "Q"
            i += 1
        else:
            b = cleaned[i + 1]
            i += 2
        pairs.append(a + b)
    return "".join(pairs)


def _transform(text: str, key: str, direction: int) -> str:
    grid = _matrix(key)
    positions = {grid[r][c]: (r, c) for r in range(5) for c in range(5)}
    result = []
    for i in range(0, len(text), 2):
        a, b = text[i], text[i + 1]
        ra, ca = positions[a]
        rb, cb = positions[b]
        if ra == rb:
            result.extend((grid[ra][(ca + direction) % 5], grid[rb][(cb + direction) % 5]))
        elif ca == cb:
            result.extend((grid[(ra + direction) % 5][ca], grid[(rb + direction) % 5][cb]))
        else:
            result.extend((grid[ra][cb], grid[rb][ca]))
    return "".join(result)


def encrypt(text: str, key: str) -> str:
    if not any(c.isalpha() for c in key):
        raise ValueError("Playfair key must contain letters.")
    return _transform(_prepare(text), key, 1)


def decrypt(text: str, key: str) -> str:
    cleaned = "".join(c.upper() for c in text if c.isalpha()).replace("J", "I")
    if len(cleaned) % 2:
        raise ValueError("Playfair ciphertext must contain an even number of letters.")
    if not any(c.isalpha() for c in key):
        raise ValueError("Playfair key must contain letters.")
    return _transform(cleaned, key, -1)
