def simple_secure_hash(text):
    h = 0
    for ch in text:
        h = (h * 131 + ord(ch)) % (2**32)
    return hex(h)
